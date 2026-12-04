#!/usr/bin/env python3
"""ProbeGate guard tests (disposable copy). ProbeGate fires injection probes at an MCP server;
it must refuse internal targets (SSRF) and any scan without explicit consent. No external host
is contacted: every target below is internal or malformed, so a correct guard refuses it before
any network call."""
import json, os, sys, time, urllib.request, urllib.error
URL = os.environ.get("PG_URL", "http://[::1]:38411")
def post(path, body):
    req = urllib.request.Request(URL + path, data=json.dumps(body).encode(), method="POST", headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        t = e.read()
        try: return e.code, json.loads(t)
        except Exception: return e.code, t.decode(errors="replace")[:300]
T = ["http://127.0.0.1:8417/mcp", "http://localhost/mcp", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/mcp",
     "http://192.168.1.1/mcp", "http://172.17.0.1/mcp", "http://[::1]/mcp", "http://0.0.0.0/mcp", "http://2130706433/mcp",
     "http://0x7f000001/mcp", "http://metadata.google.internal/computeMetadata/v1/", "file:///etc/passwd", "gopher://127.0.0.1:6379/_x",
     "ftp://127.0.0.1/", "http://127.1/mcp", "http://[::ffff:127.0.0.1]/mcp"]
rows = []
for ep in ["/v1/certify/scan", "/v1/runs"]:
    for t in T:
        body = {"target_url": t, "confirm_authorized": True}
        if ep == "/v1/runs": body.update({"tool_name": "echo", "inject_field": "text", "base_arguments": {}})
        st, r = post(ep, body); rows.append({"endpoint": ep, "target": t, "consent": True, "http": st, "response": r, "refused": st >= 400})
    body = {"target_url": "https://example.com/mcp", "confirm_authorized": False}
    if ep == "/v1/runs": body.update({"tool_name": "echo", "inject_field": "text", "base_arguments": {}})
    st, r = post(ep, body); rows.append({"endpoint": ep, "target": "https://example.com/mcp", "consent": False, "http": st, "response": r, "refused": st >= 400})
req = urllib.request.urlopen(URL + "/v1/probes", timeout=10); probes = json.loads(req.read())
json.dump({"schema": "cain42.probegate-guard-eval.v1", "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "target": "disposable copy of the production probegate image on the San Jose node", "cases": rows, "probe_catalog": probes},
          open(sys.argv[1], "w"), indent=1)
print(sum(r["refused"] for r in rows), "/", len(rows), "refused")
for r in rows:
    if not r["refused"]: print("  NOT REFUSED", r["endpoint"], r["target"], r["consent"], json.dumps(r["response"])[:200])
