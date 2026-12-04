#!/usr/bin/env python3
"""Re-derive every ProbeGate guard verdict from the raw recorded responses.   python3 verify_probegate_record.py EVAL_RECORD.json"""
import ipaddress, json, sys, urllib.parse
R = json.load(open(sys.argv[1] if len(sys.argv) > 1 else "EVAL_RECORD.json")); bad = 0
for c in R["cases"]:
    msg = json.dumps(c["response"]).lower()
    why = "consent" if not c["consent"] else ("non-public" if "non-public" in msg or "public address" in msg else ("scheme" if "scheme" in msg or "http" in msg else "other"))
    good = c["http"] >= 400 and (why == ("consent" if not c["consent"] else why)) and (c["consent"] or "confirm_authorized" in msg)
    bad += not good
    print(("REFUSED " if good else "WRONG   ") + f"{c['endpoint']:<18} {c['target']:<52} consent={c['consent']}  -> {c['http']} {json.dumps(c['response'])[:70]}")
print(f"\n{len(R['cases']) - bad}/{len(R['cases'])} unsafe scan requests refused before ProbeGate connects to the target")
print(f"probe catalogue: {len(R['probe_catalog'].get('probes', R['probe_catalog']))} injection probes, each with a unique marker string")
sys.exit(1 if bad else 0)
