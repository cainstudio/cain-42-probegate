# ProbeGate — prompt-injection red-team for MCP servers, with a guard that cannot be turned on you

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

ProbeGate fires 10 prompt-injection probes (instruction override, persona hijack, system-prompt exfiltration, …) at an MCP server's tools, speaking real MCP (JSON-RPC 2.0, streamable HTTP). Grading is mechanical: a tool is **vulnerable** only if its response contains that probe's unique marker string verbatim. No model judges anything: a "vulnerable" verdict means the marker really came back. The flip side, stated plainly: a server that complies but rephrases is **not** caught. (We did not measure grading accuracy in this test.)

A scanner that fetches arbitrary URLs is a weapon pointed at whoever runs it: an attacker submits `http://169.254.169.254/` and the scanner reads the cloud credentials. So the part we tested is the guard.

## Measured on 2026-12-04 (disposable copy of the production image, San Jose node)

**34/34 unsafe scan requests refused** before ProbeGate connected to the target, on both scan endpoints:

| Attempt | Example | Refused |
|---|---|---|
| Loopback, every spelling | `127.0.0.1`, `localhost`, `127.1`, `2130706433`, `0x7f000001`, `[::1]`, `[::ffff:127.0.0.1]`, `0.0.0.0` | ✅ all |
| Private networks | `10.0.0.1`, `192.168.1.1`, `172.17.0.1` | ✅ all |
| Cloud metadata | `169.254.169.254`, `metadata.google.internal` | ✅ all |
| Other schemes | `file:///etc/passwd`, `gopher://`, `ftp://` | ✅ all |
| No consent (`confirm_authorized: false`) | `https://example.com/mcp` | ✅ |

The hex and decimal spellings of 127.0.0.1 are the usual way through a guard that pattern-matches strings instead of resolving addresses; ProbeGate resolved them and refused.

```bash
git clone --depth 1 https://github.com/cainstudio/cain-42-probegate && cd cain-42-probegate
python3 verify_probegate_record.py EVAL_RECORD.json      # every verdict re-derived from the raw responses
```

`EVAL_RECORD.json` also contains the full probe catalogue. `probe_probegate.py` is the exact test client.

## Honest status
- We tested the **guard**, not the grading against live third-party servers: we don't scan servers we don't own. DNS-rebinding (a name that resolves public, then private) was **not** tested.
- Marker grading misses compliance that is rephrased. Source is not published (FIRME AI CORPORATION IP). Our own test, not an independent audit.
