# jsminer

![Python](https://img.shields.io/badge/python-3.x-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

> **Evidence-grounded LLM analysis of JavaScript bundles.**

Modern web apps ship large JavaScript bundles that often leak attack surface: undocumented
endpoints, credentials, internal hostnames, admin routes, feature flags, cloud resources and
debug leftovers. Regex-based scanners find well-known secret formats but miss context. Large
language models understand context but hallucinate.

**jsminer** combines the two. A large-context LLM reads the whole bundle in one call, and every
finding must quote its evidence, which is then verified against the original source. Findings
whose evidence does not match are dropped, as are findings that describe something instead of
pointing to a usable artifact (a path, URL or key). Secret-like findings are escalated to a
stronger model for a `LIVE` / `BENIGN` verdict, with confidence read from token logprobs rather
than the model's self-report. Results come out as a terminal summary and a JSON report, and
`diffreport.py` compares runs to show what a prompt or model change gained or lost.

The central design question is **how to make LLM output trustworthy enough for security work**.
Grounding, artifact gating, logprob confidence and diff-based calibration are the answers this
project explores.

![jsminer mining a bundle: findings grouped by severity, with LIVE/BENIGN verdicts on secrets](assets/demo.gif)

<sub>Recorded against the bundled fixture (`testdata/app.min.js`) with the model stubbed, the
same setup `test_jsminer.py` uses. The pipeline and output are real; the model responses are
canned, which is why the run takes 0.0s.</sub>

Nobody reads a 5MB minified bundle by hand. That's one call at 1M context, and at
DeepInfra's fp8 rate a full bundle costs about **$0.06**, so you can run this over
every JS asset in a recon pipeline instead of spot-checking the interesting-looking ones.

## Contents

- [Install](#install)
- [Use](#use)
- [Model names](#model-names)
- [How it works](#how-it-works)
- [Provider pinning](#provider-pinning)
- [Test](#test)
- [Diffing runs](#diffing-runs)
- [Calibration](#calibration)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Ethics and responsible use](#ethics-and-responsible-use)

## Install

```sh
export LITELLM_BASE_URL="https://your-litellm/v1"
export LITELLM_API_KEY="sk-..."
```

Needs `openai` and `requests`. Nothing else.

## Use

```sh
./jsminer.py https://target.example.com               # crawl page, pull every script
./jsminer.py https://target.example.com/static/app.js # one bundle
./jsminer.py ./dist                                   # local build output
./jsminer.py https://a.example https://b.example -o report.json -j 8
```

Useful flags:

| | |
|---|---|
| `-o report.json` | machine-readable output for the rest of your pipeline |
| `--min-severity medium` | drop the noise floor |
| `--escalate all` | run every category through the verdict tier, not just secrets |
| `--escalate none` | bulk pass only, cheapest mode |
| `--effort high` | more reasoning on the bulk pass |
| `-j 8` | parallel sources |
| `--list-models` | list the model names your key can actually call |
| `--third-party` | also mine vendor CDN assets (skipped by default) |
| `--keep-prose` | keep findings whose `value` is a description, not an artifact |
| `--no-provider-pin` | if your proxy strips OpenRouter routing (see below) |

## Model names

`openrouter/deepseek/deepseek-v4.1-flash` is LiteLLM's *upstream routing string*, not
necessarily the alias your key can call. Find the real names first:

```sh
./jsminer.py --list-models .
export JSMINER_BULK_MODEL=<cheap one>
export JSMINER_ESC_MODEL=<stronger one>
```

A rejected model name aborts the whole run with exit 3 rather than failing per-source
and writing an empty report.

## How it works

```mermaid
flowchart TD
    A["<b>ACQUIRE</b><br/>page → script tags + inline blocks,<br/>or local files / dirs"]
    B["<b>EXTRACT</b><br/>whole bundle → deepseek-v4-flash-0731<br/>structured JSON out"]
    C{"<b>GROUND</b><br/>finding found in<br/>the real source?"}
    G{"<b>ARTIFACT GATE</b><br/>is value a usable artifact,<br/>not a description?"}
    D{"secret?"}
    E["<b>ESCALATE</b><br/>deepseek-v4.1-flash<br/>one-token verdict + logprob"]
    F["<b>REPORT</b><br/>terminal summary + JSON artifact,<br/>with running cost"]
    X["dropped as ungrounded<br/>(counted in the report)"]
    Y["dropped as prose<br/>(counted in the report)"]

    A --> B --> C
    C -- yes --> G
    C -- no --> X
    G -- yes --> D
    G -- no --> Y
    D -- yes --> E --> F
    D -- no --> F

    classDef drop fill:#3d1f1f,stroke:#f85149,color:#ffa198
    classDef gate fill:#2d2a13,stroke:#d29922,color:#e3b341
    class X,Y drop
    class C,G,D gate
```

**Grounding is the part that makes this trustworthy.** The model must quote its
evidence byte-for-byte; jsminer then greps that quote against the original source
(whitespace-normalized) and discards anything that doesn't match. Hallucinated
endpoints and invented API keys die here, at zero extra model spend. The report
counts what it dropped so you can watch that number — if it climbs, your prompt or
your provider changed.

**Confidence comes from logprobs, not from self-report.** Asking a model how
confident it is produces noise. Instead the verdict tier is forced to emit a single
decisive token (`LIVE` / `BENIGN`) and jsminer reads that token's logprob. A `BENIGN`
verdict at ≥90% demotes the finding to `info`, which is what keeps Stripe publishable
keys and Sentry DSNs out of your high-severity list without hiding them.

**The artifact gate keeps `value` machine-usable.** Under-specified findings make the
model drift from artifacts into labels — `"User endpoints"`, `"Batch loan approval
command"` — which are useless downstream. A value survives only if it has no
whitespace (path, URL, identifier, key) or appears verbatim in the source, so
`/runreports/Demand Vs Collection` lives and `"System navigation"` dies. Every
surviving `value` is greppable and fuzzer-pasteable.

**Two tiers.** Bulk extraction runs on the cheap model; only high-stakes findings pay
for the stronger one. A 6.7MB Angular bundle, fully mined: **$0.16**.

## Provider pinning

On OpenRouter these models are served by 20–29 different providers, and routing is
dynamic. Unpinned, four things vary per request:

- **Who receives your data.** For `deepseek-v4-flash-0731` the pool includes Baidu,
  Alibaba, Cloudflare, DigitalOcean, Together, Phala and ~20 more. If you're mining a
  client's bundle under an NDA, "some inference provider, we're not sure which" is not
  an answer you want to give.
- **Price.** $0.04 → $0.44 per M input tokens. An 11x spread for the same model.
- **Context.** The headline 1.31M window exists on one provider. Reka and CoreWeave
  serve the same model at 262K — so an unpinned full-bundle call fails intermittently
  for no visible reason.
- **Quantization.** The cheap end is fp4, mid-tier is fp8. Silent quality variance in
  a tool whose output you may have to defend in a report.

So `PROVIDER_ROUTING` in `jsminer.py` pins DeepInfra, fp8, `allow_fallbacks: False`
(fail closed rather than spill), `data_collection: "deny"`. Change the vendor to
whoever you've actually diligenced — just pin *something*. If your LiteLLM config
strips the `provider` block, pass `--no-provider-pin` and enforce routing in the
proxy config instead.

## Test

```sh
python3 test_jsminer.py
```

Stubs the model and exercises acquisition, dedup, grounding, escalation and reporting
against a fixture bundle with planted artifacts — including two deliberately
hallucinated findings that the grounding gate must drop. All fixtures are synthetic;
see [`testdata/README.md`](testdata/README.md).

## Diffing runs

Every calibration change both suppresses noise and buries real findings. Only a diff
shows you the second half:

```sh
cp report.json baseline.json
# ...change the prompt...
./jsminer.py https://target -o report.json
./diffreport.py baseline.json report.json
```

![diffreport comparing two runs: one finding lost, two demoted](assets/diff.gif)

<sub>Same fixture, second run with one finding removed and two re-rated to show each section.</sub>

`GAINED` / `LOST` / `RESEVERITY`. Read `LOST` first — that is where a tightened rule
has quietly thrown away something real.

## Calibration

The default prompt fights four specific failure modes, learned from real bundles:

- **Severity inflation.** An untuned run rated 25 of 71 findings `medium`, and all of
  them were Angular router entries — which every SPA ships to every browser by design.
  The rubric now pins client-side route tables at `info` unless the bundle also shows
  the route lacks an authz check, and tells the model outright that if everything is
  medium it has ranked nothing.
- **Vendor noise.** Libraries compiled into the main bundle (CKEditor, CKBox, webpack,
  rxjs) can't be filtered by hostname. The prompt suppresses their internals unless
  they carry a target-specific value.
- **Duplicate code sites.** The same line gets reported twice under two different
  labels, so dedup keys on normalized evidence as well as value.
- **Overcorrection.** The first tightening pass cut `medium` from 25 to 10 and fixed
  the route-table noise, but it also buried `/hooks`, `/external-services` and a
  bulk-import path hardcoded to `/loans/1/guarantors`. Config-write endpoints and
  hardcoded resource ids now hold `medium` regardless of how routine they look — they
  are an exfiltration path and a free authorization test respectively.

### A note on the verdict tier

If every finding comes back `"verdict": null`, the escalation call is returning empty
content. These models are reasoning-capable and a small `max_tokens` gets spent
thinking rather than answering. jsminer disables reasoning on the verdict call and
reconstructs the answer from logprob tokens if `content` is empty, but if you swap in
a different model and see all-null verdicts, that is the first thing to check.

## Limitations

- **No formal benchmark yet.** The test suite checks the pipeline with a stubbed model on
  synthetic fixtures; precision and recall on a labelled dataset are not yet measured.
- **Grounding stops invented evidence, not wrong interpretation.** A finding can quote real
  source text and still misjudge its meaning or severity.
- **Recall is unmeasured.** Dropping unverifiable findings by design favours precision;
  how much real attack surface is missed is unknown.
- **Model and provider dependence.** Results vary across models, versions and quantization;
  reasoning models can return null verdicts (see above).
- **Calibration is empirical.** Severity rules were tuned on a small number of real bundles
  and checked with diffs, not validated systematically.
- **Static only.** Code loaded at runtime, heavily obfuscated, or split into lazily loaded
  chunks that are never fetched may be missed.
- **Logprob confidence is a signal, not a probability of exploitability.** It measures the
  model's certainty about its own verdict, not ground truth.

## Roadmap

- [ ] Labelled benchmark of synthetic bundles with ground-truth findings; report precision
      and recall per category
- [ ] Baseline comparison against regex-based tools (e.g. gitleaks, LinkFinder)
- [ ] **Robustness testing:** apply semantics-preserving transformations (minification,
      identifier renaming, statement reordering, string splitting) and use `diffreport.py`
      to measure whether findings stay stable, a metamorphic test of the LLM detector itself
- [ ] Measure how often grounding and the artifact gate fire across models and providers
- [ ] CI workflow running the test suite on every push

## Ethics and responsible use

- Only point this at targets you're authorized to assess.
- `evidence` in the JSON report is verbatim target source. Treat the report at the
  same classification as the target.
- Findings are leads, not conclusions. A `LIVE` verdict on a credential means
  "worth testing", not "confirmed valid" — jsminer never sends a candidate
  credential anywhere to check it.
- Bundles are sent to a third-party inference provider. Pin one whose data-handling
  terms fit your engagement (see [Provider pinning](#provider-pinning)).
- All test data in this repository is synthetic. No real target source is included.

## License

[MIT](LICENSE)
