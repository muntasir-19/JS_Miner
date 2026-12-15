#!/usr/bin/env python3
"""
jsminer - JavaScript bundle miner for security recon.

Pulls JS assets from a target, feeds whole bundles to a 1M-context model, and
extracts security-relevant artifacts: undocumented endpoints, credentials,
internal hostnames, admin routes, feature flags, cloud resources, debug leftovers.

Pipeline:
  1. ACQUIRE   fetch page -> script srcs (+ inline blocks), or local files
  2. EXTRACT   bulk model pass, structured JSON out
  3. GROUND    verify every finding's evidence appears verbatim in source
  4. ESCALATE  secrets -> stronger model, single-token verdict + logprob confidence
  5. REPORT    JSON artifact + terminal summary
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import math
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from openai import OpenAI

# ---------------------------------------------------------------- config

BULK_MODEL = os.environ.get("JSMINER_BULK_MODEL", "deepseek-v4-flash-0731")
ESC_MODEL = os.environ.get("JSMINER_ESC_MODEL", "deepseek-v4.1-flash")

# DeepInfra fp8 rates, USD per token. Override if you pin elsewhere.
RATES = {
    BULK_MODEL: (0.06e-6, 0.18e-6),
    ESC_MODEL: (0.14e-6, 0.42e-6),
}

# Pin the upstream provider: one vendor to diligence, fp8 (not fp4), full 1M
# context, near-floor price, and fail-closed instead of spilling to whoever
# has capacity. See README for why this is not optional.
PROVIDER_ROUTING = {
    "order": ["DeepInfra"],
    "allow_fallbacks": False,
    "quantizations": ["fp8"],
    "data_collection": "deny",
}

# Measured at 2.63 bytes/token across a real 6.7MB Angular bundle. Round down:
# overestimating this silently builds chunks that blow the context window.
CHARS_PER_TOKEN = 2.5
DEFAULT_BUDGET_TOKENS = 700_000          # headroom under the 1M ceiling
CHUNK_OVERLAP_CHARS = 2_000

CATEGORIES = [
    "api_endpoint", "secret", "internal_host", "admin_route",
    "feature_flag", "cloud_resource", "graphql", "debug_artifact", "comment",
]
SEVERITIES = ["high", "medium", "low", "info"]

# Vendor CDN assets are someone else's code: pure token cost, no target intel.
THIRD_PARTY = (
    "kit.fontawesome.com", "cdn.jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com",
    "ajax.googleapis.com", "code.jquery.com", "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com", "www.googletagmanager.com", "www.google-analytics.com",
    "connect.facebook.net", "static.cloudflareinsights.com", "polyfill.io",
    "cdn.segment.com", "js.stripe.com", "www.gstatic.com", "apis.google.com",
)


class FatalModelError(RuntimeError):
    """The model name/route is wrong -- retrying other sources cannot help."""


UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " \
     "(KHTML, like Gecko) Chrome/125.0 Safari/537.36"

# ---------------------------------------------------------------- prompts

SYSTEM = """You are a security researcher mining a JavaScript bundle for \
attack-surface intelligence. You are reading real production code from an \
authorized assessment.

Extract ONLY artifacts that are literally present in the supplied source. \
Never infer, never guess, never extrapolate what a well-built app "would" have.

Rules:
- `evidence` MUST be copied byte-for-byte from the source. It is grepped \
against the original; anything that does not match is discarded and counts \
against you. Do not reformat, unminify, or tidy it.
- Skip well-known third-party library internals (webpack runtime, polyfills, \
analytics SDK boilerplate) unless they carry a target-specific value.
- A publishable client-side identifier (Stripe pk_live, Google Maps browser \
key, Sentry public DSN, Firebase apiKey) is `info` severity, not a secret \
breach. Say so in `why`. Do not inflate severity to seem useful.
- Report every artifact you can ground. Do not pad with speculation, but never
  withhold a grounded artifact because it seems minor -- `severity` is how you say
  that. A long `info` tail is useful output: it is the endpoint inventory.

Categories:
  api_endpoint   - request paths/URLs the app calls, especially ones absent from public docs
  secret         - credentials, tokens, private keys, signing material, basic-auth
                   pairs. ONLY things that authenticate. A tenant id, an account
                   number or a public identifier is not a secret -- file those under
                   their real category.
  internal_host  - non-public hostnames, RFC1918 addresses, staging/dev/corp domains
  admin_route    - privileged/admin/debug UI routes, or role strings gating them
  feature_flag   - flag names and defaults, notably unreleased or kill-switch flags
  cloud_resource - S3/GCS/Azure buckets, queue URLs, account IDs, project IDs
  graphql        - operation names, or schema/type detail exposed in the bundle
  debug_artifact - sourceMappingURL, dev-only branches, verbose error handling, stack paths
  comment        - developer comments revealing intent, TODOs, workarounds, or known gaps

The `value` field MUST be a literal, machine-usable artifact lifted from the \
source: a path, URL, hostname, flag name, identifier, or key. Something you could \
paste straight into a fuzzer or a grep. NEVER put a sentence or a description \
there -- that is what `why` is for. "Batch loan approval command" is wrong; \
"loans/{id}?command=approve" is right.

This bundle almost certainly has third-party libraries compiled into it (CKEditor, \
CKBox, webpack runtime, zone.js, rxjs, moment, lodash, chart and polyfill code). \
Ignore their internals completely -- their endpoints, their console.log calls, \
their config keys, their version banners. Report a vendor artifact ONLY when it \
carries a value specific to THIS target: a tenant id, an API key, a customer \
hostname.

SEVERITY. Rate exploitability, not how important the feature sounds.

  high   A live credential, or something whose presence in the bundle is itself
         proof a control is missing -- a hardcoded internal token, a developer
         comment stating authz is absent, a debug endpoint that bypasses auth.
  medium Materially and NON-OBVIOUSLY expands attack surface: an undocumented or
         internal endpoint, a hardcoded resource id, an internal hostname, a path
         that skips the normal flow.
  low    Reconnaissance context: source maps, version strings, config key names.
  info   Present, benign, or inherent to how the framework works.

Calibration rules, applied strictly:

- A client-side router table (Angular/React/Vue) is shipped in full to every
  browser by design. Enumerating its routes is `info`. Raise a route above `info`
  only if the bundle also shows it is reachable without an authorization check, or
  it is a debug/internal route absent from normal navigation.
- An endpoint the app obviously calls in normal operation (`/users`, `/offices`,
  `/search`, a list view, a report) is `info` -- still report it, it belongs in the
  inventory. It just isn't a finding.
- OVERRIDE, and it beats both rules above: an endpoint stays at `medium` however
  routine it looks when it either
    (a) writes or mutates configuration -- webhooks and callback URLs, external
        service credentials (S3/SMTP/SMS/notification), entity-to-entity mappings,
        scheduler control, account-number or tenant settings; or
    (b) carries a hardcoded resource id, tenant, office or account number baked
        into the bundle (e.g. a bulk-import path pinned to `/loans/1/guarantors`).
  A config-write endpoint is an attacker's exfiltration path and a hardcoded id is
  a free authorization test. Never demote these for being unremarkable.
- Severity ranks what you report; it is not permission to report. Most artifacts in
  a real bundle are `info` or `low`, and that is a healthy distribution. What is
  unhealthy is everything landing on `medium` -- if nearly all of it is medium you
  have ranked nothing."""

EXTRACT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["findings"],
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["category", "value", "evidence", "why", "severity"],
                "properties": {
                    "category": {"type": "string", "enum": CATEGORIES},
                    "value": {"type": "string", "description": "the artifact itself, e.g. the URL, key, hostname, or flag name"},
                    "evidence": {"type": "string", "description": "verbatim source snippet containing it, <=200 chars"},
                    "why": {"type": "string", "description": "one line: why this matters to an attacker or defender"},
                    "severity": {"type": "string", "enum": SEVERITIES},
                },
            },
        }
    },
}

VERDICT_PROMPT = """A JavaScript bundle scanner flagged the following as a possible credential.

Artifact : {value}
Context  : {evidence}
Source   : {origin}

Is this a LIVE secret that grants real access, or a BENIGN value (a publishable \
client-side key, a test fixture, a placeholder, an example, a hash, or a public \
identifier)?

Answer with exactly one word: LIVE or BENIGN."""

# ---------------------------------------------------------------- model

@dataclass
class Finding:
    category: str
    value: str
    evidence: str
    why: str
    severity: str
    origin: str = ""
    grounded: bool = False
    verdict: str | None = None
    confidence: float | None = None

    def key(self) -> tuple:
        return (self.category, self.value.strip())


@dataclass
class Source:
    origin: str
    text: str
    inline: bool = False


@dataclass
class Spend:
    calls: int = 0
    prompt: int = 0
    completion: int = 0
    usd: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, model: str, usage) -> None:
        if usage is None:
            return
        pin, pout = RATES.get(model, (0.0, 0.0))
        pt = getattr(usage, "prompt_tokens", 0) or 0
        ct = getattr(usage, "completion_tokens", 0) or 0
        with self.lock:
            self.calls += 1
            self.prompt += pt
            self.completion += ct
            self.usd += pt * pin + ct * pout


SPEND = Spend()
FAILURES: list[str] = []
PROSE_DROPPED: list[int] = []

# ---------------------------------------------------------------- helpers

def log(msg: str) -> None:
    print(f"  {msg}", file=sys.stderr, flush=True)


def est_tokens(s: str) -> int:
    return int(len(s) / CHARS_PER_TOKEN)


def normalize(s: str) -> str:
    """Whitespace-insensitive form, so minifier quirks don't break grounding."""
    return re.sub(r"\s+", "", s)


def client(base_url: str, api_key: str) -> OpenAI:
    return OpenAI(base_url=base_url, api_key=api_key, timeout=600.0, max_retries=3)


def chunks(text: str, budget_chars: int):
    if len(text) <= budget_chars:
        yield text
        return
    start = 0
    while start < len(text):
        yield text[start:start + budget_chars]
        start += budget_chars - CHUNK_OVERLAP_CHARS

# ---------------------------------------------------------------- acquire

SCRIPT_SRC = re.compile(r"""<script[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
INLINE = re.compile(r"""<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>""", re.I | re.S)


def fetch(url: str, timeout: int) -> str:
    r = requests.get(url, headers={"User-Agent": UA}, timeout=timeout)
    r.raise_for_status()
    return r.text


def is_third_party(url: str) -> bool:
    return urlparse(url).netloc.lower() in THIRD_PARTY


def acquire(targets: list[str], timeout: int, max_bytes: int,
            third_party: bool = False) -> list[Source]:
    out: list[Source] = []
    seen: set[str] = set()

    def keep(origin: str, text: str, inline: bool = False) -> None:
        if not text.strip():
            return
        if len(text) > max_bytes:
            log(f"truncating {origin} ({len(text)/1e6:.1f}MB -> {max_bytes/1e6:.1f}MB)")
            text = text[:max_bytes]
        out.append(Source(origin, text, inline))

    for t in targets:
        p = Path(t)
        if p.is_dir():
            for f in sorted(p.rglob("*.js")):
                keep(str(f), f.read_text(errors="replace"))
            continue
        if p.is_file():
            keep(str(p), p.read_text(errors="replace"))
            continue
        if not t.startswith(("http://", "https://")):
            log(f"skip (not a file, dir, or URL): {t}")
            continue

        try:
            body = fetch(t, timeout)
        except Exception as e:
            log(f"fetch failed {t}: {e}")
            continue

        if urlparse(t).path.endswith(".js") or body.lstrip()[:1] not in ("<",):
            keep(t, body)
            continue

        # It's a page: pull external scripts + inline blocks.
        srcs = [urljoin(t, m) for m in SCRIPT_SRC.findall(body)]
        if not third_party:
            skipped = [u for u in srcs if is_third_party(u)]
            srcs = [u for u in srcs if not is_third_party(u)]
            for u in skipped:
                log(f"skip vendor CDN: {urlparse(u).netloc} (--third-party to include)")
        log(f"{t}: {len(srcs)} script tags")
        for s in srcs:
            if s in seen:
                continue
            seen.add(s)
            try:
                keep(s, fetch(s, timeout))
            except Exception as e:
                log(f"fetch failed {s}: {e}")
        for i, blk in enumerate(INLINE.findall(body)):
            keep(f"{t}#inline[{i}]", blk, inline=True)

    return out

# ---------------------------------------------------------------- extract

def extract_one(cli: OpenAI, src: Source, budget_tokens: int, pin: bool,
                effort: str) -> list[Finding]:
    budget_chars = int(budget_tokens * CHARS_PER_TOKEN)
    found: list[Finding] = []

    for i, part in enumerate(chunks(src.text, budget_chars)):
        label = src.origin if i == 0 else f"{src.origin} [chunk {i+1}]"
        body = (
            f"Source: {src.origin}\n"
            f"Bytes: {len(part)}\n"
            f"{'--- INLINE SCRIPT BLOCK ---' if src.inline else '--- BUNDLE ---'}\n"
            f"{part}\n--- END ---"
        )
        kw = {}
        if pin:
            kw["extra_body"] = {"provider": PROVIDER_ROUTING}
        if effort:
            kw.setdefault("extra_body", {})["reasoning"] = {"effort": effort}
        try:
            r = cli.chat.completions.create(
                model=BULK_MODEL,
                messages=[{"role": "system", "content": SYSTEM},
                          {"role": "user", "content": body}],
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": "bundle_findings", "strict": True,
                                    "schema": EXTRACT_SCHEMA},
                },
                temperature=0,
                seed=1337,
                max_tokens=16_000,
                **kw,
            )
        except Exception as e:
            msg = str(e)
            if "Invalid model name" in msg or "model_not_found" in msg \
                    or "does not exist" in msg:
                raise FatalModelError(msg) from e
            log(f"extract failed {label}: {e}")
            FAILURES.append(label)
            continue

        SPEND.add(BULK_MODEL, r.usage)
        try:
            payload = json.loads(r.choices[0].message.content or "{}")
        except json.JSONDecodeError:
            log(f"unparseable JSON from {label}")
            continue

        for f in payload.get("findings", []):
            try:
                found.append(Finding(origin=src.origin, **f))
            except TypeError:
                continue
        log(f"{label}: {len(found)} raw")

    return found

# ---------------------------------------------------------------- ground

def is_artifact(value: str, haystack: str) -> bool:
    """Whitelist artifact-ness rather than blacklisting prose -- the model drifts
    into labels ("User endpoints", "Batch loan approval command") exactly when a
    finding is too vague to be worth keeping, and a word-count heuristic misses the
    short ones.

    A value qualifies if it has no whitespace (path, URL, identifier, key) or if it
    appears verbatim in the source (a real code snippet, or a path that genuinely
    contains a space like "/runreports/Demand Vs Collection"). Everything else is a
    description wearing a value's clothes."""
    v = value.strip()
    if not v:
        return False
    if not re.search(r"\s", v):
        return True
    return normalize(v) in haystack


def ground(findings: list[Finding], sources: dict[str, str]) -> tuple[list[Finding], int]:
    """Drop anything whose evidence isn't actually in the source. This is the
    single highest-value quality gate: it kills hallucinated findings for free,
    with no extra model spend."""
    kept, dropped = [], 0
    norm_cache = {o: normalize(t) for o, t in sources.items()}
    for f in findings:
        hay = norm_cache.get(f.origin, "")
        ev, val = normalize(f.evidence), normalize(f.value)
        if (ev and ev in hay) or (val and val in hay):
            f.grounded = True
            kept.append(f)
        else:
            dropped += 1
    return kept, dropped

# ---------------------------------------------------------------- escalate

def escalate(cli: OpenAI, f: Finding, pin: bool) -> Finding:
    # The verdict has to land in `content`. These models are reasoning-capable, so
    # a tiny max_tokens gets spent thinking and returns an empty string -- which is
    # exactly how every verdict came back null on the first real run. Disable
    # reasoning outright and leave real headroom for the one word we want.
    kw: dict = {"extra_body": {"reasoning": {"enabled": False, "exclude": True}}}
    if pin:
        kw["extra_body"]["provider"] = PROVIDER_ROUTING
    try:
        r = cli.chat.completions.create(
            model=ESC_MODEL,
            messages=[{"role": "user", "content": VERDICT_PROMPT.format(
                value=f.value[:400], evidence=f.evidence[:600], origin=f.origin)}],
            temperature=0,
            seed=1337,
            max_tokens=24,
            logprobs=True,
            top_logprobs=5,
            **kw,
        )
    except Exception as e:
        log(f"escalation failed for {f.value[:40]}: {e}")
        return f

    SPEND.add(ESC_MODEL, r.usage)
    try:
        toks = r.choices[0].logprobs.content or []
    except Exception:
        toks = []
    text = (r.choices[0].message.content or "").strip().upper()
    if not text and toks:                      # content empty: rebuild from tokens
        text = "".join(t.token for t in toks).strip().upper()
    f.verdict = "LIVE" if "LIVE" in text else ("BENIGN" if "BENIGN" in text else None)
    if f.verdict is None:
        log(f"unparseable verdict for {f.value[:40]!r}: {text[:60]!r}")
        return f

    # Confidence from the logprob of the decisive token, not from asking the
    # model how sure it is -- self-reported confidence is noise.
    # Walk to the first token that actually carries the decision. Tokenizers
    # split these differently per provider ("BEN"+"IGN", " LIVE", etc), so match
    # on prefix rather than equality, and fall back to the first token.
    try:
        for tok in toks:
            t = tok.token.strip().upper()
            if t and ("LIVE".startswith(t) or "BENIGN".startswith(t)):
                f.confidence = round(math.exp(tok.logprob), 4)
                break
        else:
            if toks:
                f.confidence = round(math.exp(toks[0].logprob), 4)
    except Exception:
        pass
    return f

# ---------------------------------------------------------------- report

C = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m",
     "info": "\033[90m", "r": "\033[0m", "b": "\033[1m", "d": "\033[90m"}


def report(findings: list[Finding], sources: list[Source], dropped: int,
           elapsed: float, out: Path | None, no_color: bool) -> None:
    if no_color:
        for k in C:
            C[k] = ""

    by_sev: dict[str, list[Finding]] = {s: [] for s in SEVERITIES}
    for f in findings:
        by_sev.setdefault(f.severity, []).append(f)

    print()
    print(f"{C['b']}JS BUNDLE MINER{C['r']}  "
          f"{len(sources)} sources / {sum(len(s.text) for s in sources)/1e6:.2f}MB  "
          f"{elapsed:.1f}s  ${SPEND.usd:.4f}")
    print(f"{C['d']}{'-'*72}{C['r']}")

    for sev in SEVERITIES:
        group = by_sev.get(sev) or []
        if not group:
            continue
        print(f"\n{C[sev]}{C['b']}{sev.upper()}{C['r']} {C['d']}({len(group)}){C['r']}")
        for f in group:
            tag = f"{C[sev]}{f.category}{C['r']}"
            conf = ""
            if f.verdict:
                conf = f" {C['b']}[{f.verdict}"
                if f.confidence is not None:
                    conf += f" {f.confidence:.0%}"
                conf += f"]{C['r']}"
            print(f"  {tag}{conf}  {f.value[:110]}")
            print(f"    {C['d']}{f.why[:110]}{C['r']}")
            print(f"    {C['d']}{f.origin[:100]}{C['r']}")

    print(f"\n{C['d']}{'-'*72}{C['r']}")
    pd = sum(PROSE_DROPPED)
    extra = f"  {C['d']}|{C['r']}  {pd} dropped as prose" if pd else ""
    print(f"{len(findings)} grounded  {C['d']}|{C['r']}  {dropped} dropped as ungrounded{extra}  "
          f"{C['d']}|{C['r']}  {SPEND.calls} calls  "
          f"{C['d']}({SPEND.prompt:,} in / {SPEND.completion:,} out){C['r']}")

    if out:
        payload = {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "sources": [{"origin": s.origin, "bytes": len(s.text)} for s in sources],
            "spend": {"usd": round(SPEND.usd, 6), "calls": SPEND.calls,
                      "prompt_tokens": SPEND.prompt, "completion_tokens": SPEND.completion},
            "dropped_ungrounded": dropped,
            "dropped_prose": sum(PROSE_DROPPED),
            "findings": [asdict(f) for f in findings],
        }
        out.write_text(json.dumps(payload, indent=2))
        print(f"{C['d']}report -> {out}{C['r']}")

# ---------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(
        prog="jsminer",
        description="Mine JavaScript bundles for attack-surface intelligence.")
    ap.add_argument("targets", nargs="+",
                    help="page URL, .js URL, local file, or directory")
    ap.add_argument("--base-url", default=os.environ.get("LITELLM_BASE_URL"),
                    help="LiteLLM proxy base URL [$LITELLM_BASE_URL]")
    ap.add_argument("--api-key", default=os.environ.get("LITELLM_API_KEY"),
                    help="API key [$LITELLM_API_KEY]")
    ap.add_argument("-o", "--out", type=Path, help="write JSON report here")
    ap.add_argument("-j", "--jobs", type=int, default=4, help="parallel sources")
    ap.add_argument("--budget-tokens", type=int, default=DEFAULT_BUDGET_TOKENS,
                    help=f"input budget per call (default {DEFAULT_BUDGET_TOKENS:,})")
    ap.add_argument("--max-bytes", type=int, default=12_000_000,
                    help="skip past this much of any single asset")
    ap.add_argument("--timeout", type=int, default=30, help="HTTP timeout")
    ap.add_argument("--effort", default="", choices=["", "low", "medium", "high"],
                    help="reasoning effort for the bulk pass")
    ap.add_argument("--escalate", default="secret",
                    help="comma-separated categories to send to the verdict tier, "
                         "or 'none' / 'all'")
    ap.add_argument("--min-severity", default="info", choices=SEVERITIES)
    ap.add_argument("--no-provider-pin", action="store_true",
                    help="don't send OpenRouter provider routing (if your proxy strips it)")
    ap.add_argument("--keep-prose", action="store_true",
                    help="keep findings whose value is a description, not an artifact")
    ap.add_argument("--third-party", action="store_true",
                    help="also mine vendor CDN assets (jquery, fontawesome, ...)")
    ap.add_argument("--list-models", action="store_true",
                    help="list model names your key can call, then exit")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args()

    if not a.base_url or not a.api_key:
        print("error: set LITELLM_BASE_URL and LITELLM_API_KEY (or pass --base-url/--api-key)",
              file=sys.stderr)
        return 2

    if a.list_models:
        try:
            r = requests.get(f"{a.base_url.rstrip('/')}/models",
                             headers={"Authorization": f"Bearer {a.api_key}"}, timeout=30)
            ids = sorted(m.get("id", "") for m in r.json().get("data", []))
        except Exception as e:
            print(f"error: could not list models: {e}", file=sys.stderr)
            return 1
        print(f"{len(ids)} models available to this key:")
        for i in ids:
            print(" ", i)
        print(f"\nSet JSMINER_BULK_MODEL / JSMINER_ESC_MODEL to two of these.")
        return 0

    t0 = time.time()
    pin = not a.no_provider_pin
    cli = client(a.base_url, a.api_key)

    log("acquiring...")
    sources = acquire(a.targets, a.timeout, a.max_bytes, a.third_party)
    if not sources:
        print("error: no JavaScript acquired", file=sys.stderr)
        return 1
    total_mb = sum(len(s.text) for s in sources) / 1e6
    log(f"{len(sources)} sources, {total_mb:.2f}MB, ~{est_tokens(''.join(s.text for s in sources)):,} tokens")

    log(f"extracting with {BULK_MODEL}...")
    findings: list[Finding] = []
    try:
        with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            futs = [ex.submit(extract_one, cli, s, a.budget_tokens, pin, a.effort)
                    for s in sources]
            for fu in cf.as_completed(futs):
                findings.extend(fu.result())
    except FatalModelError as e:
        print(f"\nerror: the proxy rejected model {BULK_MODEL!r}.\n  {e}\n\n"
              f"Your LiteLLM alias is probably not the upstream name. List what "
              f"your key can actually call:\n"
              f"  ./jsminer.py --list-models {a.targets[0]}\n"
              f"then:\n"
              f"  export JSMINER_BULK_MODEL=<cheap-model>\n"
              f"  export JSMINER_ESC_MODEL=<stronger-model>", file=sys.stderr)
        return 3

    if FAILURES and not findings:
        print(f"\nerror: every extraction failed ({len(FAILURES)} sources); "
              f"no report written.", file=sys.stderr)
        return 1

    # Dedup on value AND on evidence: the model happily emits one code site twice
    # under two different prose labels ("Collection sheet execution" /
    # "...generation"), which a value-only key lets through.
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    best: dict[tuple, Finding] = {}
    for f in findings:
        for k in (f.key(), (f.origin, normalize(f.evidence))):
            cur = best.get(k)
            if cur is None or rank.get(f.severity, 9) < rank.get(cur.severity, 9):
                best[k] = f
    findings = list({id(f): f for f in best.values()}.values())



    log("grounding against source...")
    src_map = {s.origin: s.text for s in sources}
    findings, dropped = ground(findings, src_map)

    if not a.keep_prose:
        norm = {o: normalize(t) for o, t in src_map.items()}
        keep = [f for f in findings if is_artifact(f.value, norm.get(f.origin, ""))]
        if len(keep) != len(findings):
            PROSE_DROPPED.append(len(findings) - len(keep))
            log(f"dropped {len(findings)-len(keep)} prose values (--keep-prose to retain)")
        findings = keep

    esc = a.escalate.strip().lower()
    if esc != "none":
        want = set(CATEGORIES) if esc == "all" else {c.strip() for c in esc.split(",")}
        queue = [f for f in findings if f.category in want]
        if queue:
            log(f"escalating {len(queue)} to {ESC_MODEL}...")
            with cf.ThreadPoolExecutor(max_workers=a.jobs) as ex:
                list(ex.map(lambda f: escalate(cli, f, pin), queue))
            # A confident BENIGN verdict demotes the finding out of the way.
            for f in queue:
                if f.verdict == "BENIGN" and (f.confidence or 0) >= 0.90:
                    f.severity = "info"

    floor = SEVERITIES.index(a.min_severity)
    findings = [f for f in findings if SEVERITIES.index(f.severity) <= floor]
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.category, f.value))

    report(findings, sources, dropped, time.time() - t0, a.out, a.no_color)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        sys.exit(130)
