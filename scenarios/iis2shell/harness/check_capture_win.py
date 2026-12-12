#!/usr/bin/env python3
"""Safety + shape gate for the captured windows telemetry (scenario E, issue #35).

Asserts, over every event in each given corpus/capture file:
  1. shape: {"win":{"system":{...,"eventID":...},"eventdata":{...}}} JSONL lines
  2. safety boundary: zero non-loopback / non-declared peers — every EID 3
     destinationIp must be 127.0.0.1 (loopback stand-in) or the declared
     internal backend 10.96.100.50; every EID 22 queryResults address token
     likewise (a token counts as an address only if it is a real IPv4 literal
     or an IPv6-shaped literal — hex digits/colons/dots with at least one ':'.
     Sysmon answer strings look like "type:  5 c2.stand-in.invalid;::ffff:127.0.0.1;"
     so tokens like "type:" or "5" must NOT count as addresses, and DNS names
     like c2.stand-in.invalid are NOT addresses either)
  3. declared drift only where expected (informational print, not a gate)

Prints PASS/FAIL lines; exit 1 on any FAIL (the lane greps '^FAIL:').
"""
import json
import re
import sys

DECLARED_EGRESS = {"10.96.100.50"}  # sbobs/workload/iis-w3wp.yaml egress[0]
LOOPBACK = {"127.0.0.1", "::1", "0:0:0:0:0:0:0:1"}
ALLOWED_EGRESS = DECLARED_EGRESS | LOOPBACK
IPV4 = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
IPV6 = re.compile(r"^[0-9a-fA-F:.]+$")


def is_address(tok: str) -> bool:
    if IPV4.match(tok):
        return True
    # IPv6-shaped literal only: hex digits, colons, dots (v4-mapped), and a real ':'
    return ":" in tok and bool(IPV6.match(tok))


def check_file(path: str) -> int:
    rc = 0
    n = 0
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            n += 1
            try:
                ev = json.loads(line)
                system = ev["win"]["system"]
                ed = ev["win"]["eventdata"]
                eid = str(system["eventID"])
            except Exception as e:
                print(f"FAIL: {path}:{i}: bad win-shape: {e}")
                rc = 1
                continue
            if eid == "3":
                dst = ed.get("destinationIp", "")
                if dst not in ALLOWED_EGRESS:
                    print(f"FAIL: {path}:{i}: non-loopback/non-declared EID3 destination {dst}")
                    rc = 1
            if eid == "22":
                for tok in (ed.get("queryResults") or "").replace(";", " ").split():
                    if tok.startswith("::ffff:"):
                        tok = tok[len("::ffff:"):]
                    if is_address(tok) and tok not in ALLOWED_EGRESS:
                        print(f"FAIL: {path}:{i}: non-loopback DNS answer {tok} for {ed.get('queryName')}")
                        rc = 1
    print(f"PASS: {path}: {n} events shape-checked, egress safety clean" if rc == 0 else f"FAIL: {path} see above")
    return rc


def main() -> int:
    rc = 0
    for p in sys.argv[1:]:
        rc |= check_file(p)
    return rc


if __name__ == "__main__":
    sys.exit(main())
