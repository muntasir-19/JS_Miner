"""Stub the model, exercise everything else: acquire -> dedup -> ground -> escalate -> report."""
import sys, types, json, os, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(tempfile.gettempdir(), "jsminer_test.json")
sys.path.insert(0, HERE)
sys.argv = ["jsminer", "testdata/app.min.js", "-o", OUT, "--no-color",
            "--base-url", "http://stub", "--api-key", "stub"]
os.chdir(HERE)
import jsminer

U = types.SimpleNamespace(prompt_tokens=51234, completion_tokens=812)

REAL = [  # evidence copied verbatim out of the fixture
 dict(category="secret", value="AKIAIOSFODNN7EXAMPLE", evidence='awsKey:"AKIAIOSFODNN7EXAMPLE"', why="AWS access key id in client bundle", severity="high"),
 dict(category="secret", value="pk_live_51NxxFAKEFAKEFAKEdemo", evidence='stripe:"pk_live_51NxxFAKEFAKEFAKEdemo"', why="Stripe publishable key, designed to be public", severity="info"),
 dict(category="internal_host", value="https://admin-api.corp.internal.acme-demo.test", evidence='internal:"https://admin-api.corp.internal.acme-demo.test"', why="internal admin API hostname", severity="medium"),
 dict(category="api_endpoint", value="/api/v2/internal/debug/dump-config", evidence='fetch(A.base+"/internal/debug/dump-config")', why="undocumented config dump endpoint", severity="high"),
 dict(category="admin_route", value="/admin/impersonate", evidence='{p:"/admin/impersonate",role:"superadmin"}', why="user impersonation route", severity="high"),
 dict(category="feature_flag", value="adminImpersonate", evidence="adminImpersonate:!1", why="unreleased impersonation flag", severity="medium"),
 dict(category="cloud_resource", value="s3://acme-demo-user-uploads-prod", evidence='bucket:"s3://acme-demo-user-uploads-prod"', why="prod upload bucket name", severity="medium"),
 dict(category="comment", value="SEC-4412", evidence="authz on /internal/debug/* is still handled by the edge proxy only", why="developer-confirmed authz gap", severity="high"),
 dict(category="debug_artifact", value="app.min.js.map", evidence="sourceMappingURL=app.min.js.map", why="source map exposes original source", severity="low"),
]
HALLUCINATED = [  # plausible, but not in the file -- the grounding gate must kill these
 dict(category="secret", value="sk_live_totallymadeup", evidence='secretKey:"sk_live_totallymadeup"', why="invented", severity="high"),
 dict(category="api_endpoint", value="/api/v2/admin/delete-all", evidence='fetch("/api/v2/admin/delete-all")', why="invented", severity="high"),
]
DUPE = [REAL[3] | {"severity": "low"}]  # same finding, weaker severity -> must collapse to high

class Comp:
    def create(self, **kw):
        if kw["model"] == jsminer.BULK_MODEL:
            body = json.dumps({"findings": REAL + HALLUCINATED + DUPE})
            return types.SimpleNamespace(choices=[types.SimpleNamespace(
                message=types.SimpleNamespace(content=body))], usage=U)
        # verdict tier: BENIGN for the stripe key, LIVE otherwise
        benign = "pk_live" in kw["messages"][0]["content"]
        word = "BENIGN" if benign else "LIVE"
        lp = types.SimpleNamespace(content=[types.SimpleNamespace(token=word, logprob=-0.02)])
        return types.SimpleNamespace(choices=[types.SimpleNamespace(
            message=types.SimpleNamespace(content=word), logprobs=lp)],
            usage=types.SimpleNamespace(prompt_tokens=180, completion_tokens=1))

jsminer.client = lambda *a, **k: types.SimpleNamespace(
    chat=types.SimpleNamespace(completions=Comp()))
rc = jsminer.main()
r = json.load(open(OUT))
print("\n=== ASSERTIONS ===")
vals = {f["value"] for f in r["findings"]}
def chk(name, ok): print(("PASS  " if ok else "FAIL  ") + name); return ok
ok = True
ok &= chk("exit 0", rc == 0)
ok &= chk("2 hallucinations dropped", r["dropped_ungrounded"] == 2)
ok &= chk("no invented secret survived", "sk_live_totallymadeup" not in vals)
ok &= chk("no invented endpoint survived", "/api/v2/admin/delete-all" not in vals)
ok &= chk("real AWS key survived", "AKIAIOSFODNN7EXAMPLE" in vals)
ok &= chk("all 9 real findings kept", len(r["findings"]) == 9)
dbg = [f for f in r["findings"] if f["value"] == "/api/v2/internal/debug/dump-config"][0]
ok &= chk("dedup kept highest severity", dbg["severity"] == "high")
stripe = [f for f in r["findings"] if f["value"].startswith("pk_live")][0]
ok &= chk("confident BENIGN demoted to info", stripe["severity"] == "info" and stripe["verdict"] == "BENIGN")
aws = [f for f in r["findings"] if f["value"] == "AKIAIOSFODNN7EXAMPLE"][0]
ok &= chk("LIVE verdict + logprob confidence", aws["verdict"] == "LIVE" and aws["confidence"] > 0.97)
ok &= chk("everything marked grounded", all(f["grounded"] for f in r["findings"]))
ok &= chk("spend tracked", r["spend"]["usd"] > 0)
print("\n" + ("ALL PASS" if ok else "FAILURES"))
sys.exit(0 if ok else 1)
