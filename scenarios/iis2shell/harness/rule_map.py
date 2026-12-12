#!/usr/bin/env python3
"""Derive the iis-w3wp rule map from the TRANSPILED bundle at lane time.

Usage: rule_map.py <path-to-100600_iis-w3wp_windows.xml>  (prints shell env lines)

The transpiled descriptions are the stable contract (src/codegen/windows.ts):
  "process image ... not declared"          -> exec image drift (EID 1)
  "arguments not declared"                  -> exec args drift  (EID 1, declared image only)
  "file target ... not declared"            -> opens drift      (EID 11)
  "outbound connection ... not declared"    -> egress drift     (EID 3, initiated=true)
  "DNS query ... not declared"              -> dns drift        (EID 22; absent when no dnsNames)
  rules with a frequency="..." attribute    -> sustained children (8/120s)

Emits (sourced by the workflow):
  EXEC_IMAGE_ID / EXEC_ARGS_ID / OPEN_ID / EGRESS_ID / DNS_ID (empty when absent)
  DRIFT_IDS   (all level-9 drift ids, |-separated — benign-silent gate)
  SUSTAINED_IDS (all frequency-rule ids, |-separated)
"""
import re
import sys


def main() -> int:
    path = sys.argv[1]
    xml = open(path, encoding="utf-8").read()
    rules = re.findall(r'<rule\s+id="(\d+)"([^>]*)>([\s\S]*?)</rule>', xml)
    out = {"EXEC_IMAGE_ID": "", "EXEC_ARGS_ID": "", "OPEN_ID": "", "EGRESS_ID": "", "DNS_ID": ""}
    drift, sustained = [], []
    for rid, attrs, body in rules:
        desc = re.search(r"<description>([\s\S]*?)</description>", body)
        desc = desc.group(1) if desc else ""
        if "frequency=" in attrs:
            sustained.append(rid)
        if "SBoB drift:" not in desc:
            continue
        drift.append(rid)
        if "process image" in desc:
            out["EXEC_IMAGE_ID"] = rid
        elif "arguments not declared" in desc:
            out["EXEC_ARGS_ID"] = rid
        elif "file target" in desc:
            out["OPEN_ID"] = rid
        elif "outbound connection" in desc:
            out["EGRESS_ID"] = rid
        elif "DNS query" in desc:
            out["DNS_ID"] = rid
    for k, v in out.items():
        print(f"{k}={v}")
    print(f"DRIFT_IDS={'|'.join(drift)}")
    print(f"SUSTAINED_IDS={'|'.join(sustained)}")
    missing = [k for k, v in out.items() if not v and k != "DNS_ID"]
    if missing:
        print(f"FAIL: rule map incomplete, missing: {missing}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
