#!/usr/bin/env python3
"""Export Sysmon operational events to the Wazuh windows JSON shape and split the
capture into benign / drift windows by wall-clock time.

Usage:
  export-sysmon.py --outdir telemetry-run --benign-start "<t0>" --benign-end "<t1>" \
      --drift-start "<t2>" --drift-end "<t3>" [--raw-json sysmon-dump.json]

Reads `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:json /c:5000` (or the
--raw-json file) and emits:
  <outdir>/benign.win.jsonl   events with EID in {1,3,10,11,22} in [benign-start, benign-end]
  <outdir>/drift.win.jsonl    same filter in [drift-start, drift-end]
  <outdir>/all.win.jsonl      everything captured (provenance)

Wazuh windows decoder shape (wazuh ruleset decoders for windows):
  {"win": {"system": {"providerName": ..., "eventID": "...", "timeCreated": ...,
                      "eventRecordID": ..., "channel": ..., "computer": ..., "level": ...},
           "eventdata": {<lowercase-first key>: value, ...}}}
"""
import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone

EIDS = {"1", "3", "10", "11", "22"}


def parse_ts(s: str) -> datetime:
    # wevtutil emits e.g. 2026-12-09T10:15:30.1234567+01:00 (7 fractional digits)
    s = s.strip()
    if "." in s:
        head, rest = s.split(".", 1)
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if ch in "+-Z" and i > 0 and rest[i - 1].isdigit() is False or (ch in "+-" and "T" not in rest[:i] and any(c.isdigit() for c in rest[:i])):
                tz = rest[i:]
                frac = rest[:i]
                break
        else:
            frac, tz = rest, ""
        frac = (frac + "000000")[:6]
        s = f"{head}.{frac}{tz}"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def to_wazuh_event(rec: dict) -> dict | None:
    sysd = rec.get("System", {})
    eid = str(sysd.get("EventID", ""))
    if isinstance(sysd.get("EventID"), dict):
        eid = str(sysd["EventID"].get("#text", ""))
    if eid not in EIDS:
        return None
    provider = sysd.get("Provider", {})
    pname = provider.get("@Name") or provider.get("Name") or "Microsoft-Windows-Sysmon"
    tc = sysd.get("TimeCreated", {})
    system = {
        "providerName": pname,
        "eventID": eid,
        "level": str(sysd.get("Level", "")),
        "task": str(sysd.get("Task", "")),
        "keywords": str(sysd.get("Keywords", "")),
        "eventRecordID": str(sysd.get("EventRecordID", "")),
        "channel": sysd.get("Channel", "Microsoft-Windows-Sysmon/Operational"),
        "computer": sysd.get("Computer", ""),
        "timeCreated": tc.get("@SystemTime") or tc.get("SystemTime") or "",
        "securityUserID": sysd.get("Security", {}).get("@UserID", "") if isinstance(sysd.get("Security"), dict) else "",
    }
    eventdata = {}
    ed = rec.get("EventData", {})
    for pair in ed.get("Data", []) if isinstance(ed.get("Data"), list) else ([ed["Data"]] if "Data" in ed else []):
        name = pair.get("@Name", "")
        if not name:
            continue
        key = name[0].lower() + name[1:]
        eventdata[key] = pair.get("#text", "")
    return {"win": {"system": system, "eventdata": eventdata}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--benign-start", required=True)
    ap.add_argument("--benign-end", required=True)
    ap.add_argument("--drift-start", required=True)
    ap.add_argument("--drift-end", required=True)
    ap.add_argument("--raw-json", default="")
    args = ap.parse_args()

    if args.raw_json:
        raw = open(args.raw_json, encoding="utf-8").read()
    else:
        out = subprocess.run(
            ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/f:json", "/c:5000", "/rd:true"],
            capture_output=True, text=True)
        if out.returncode != 0:
            print(f"FAIL: wevtutil export rc={out.returncode}: {out.stderr[:400]}", file=sys.stderr)
            return 1
        raw = out.stdout
    try:
        events = json.loads(raw)
    except json.JSONDecodeError:
        # wevtutil may emit a JSON array or one object per line; try line-wise
        events = [json.loads(l) for l in raw.splitlines() if l.strip().startswith("{")]
    if isinstance(events, dict):
        events = [events]

    b0, b1 = parse_ts(args.benign_start), parse_ts(args.benign_end)
    d0, d1 = parse_ts(args.drift_start), parse_ts(args.drift_end)
    benign, drift, allw = [], [], []
    for rec in events:
        ev = to_wazuh_event(rec)
        if ev is None:
            continue
        line = json.dumps(ev, ensure_ascii=False)
        allw.append(line)
        ts = parse_ts(ev["win"]["system"]["timeCreated"])
        if b0 <= ts <= b1:
            benign.append(line)
        elif d0 <= ts <= d1:
            drift.append(line)

    import os
    os.makedirs(args.outdir, exist_ok=True)
    for name, rows in (("benign.win.jsonl", benign), ("drift.win.jsonl", drift), ("all.win.jsonl", allw)):
        with open(os.path.join(args.outdir, name), "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + ("\n" if rows else ""))
    print(f"exported: benign={len(benign)} drift={len(drift)} all={len(allw)}")
    if not benign:
        print("FAIL: benign window empty (check timestamps)", file=sys.stderr)
        return 1
    if not drift:
        print("FAIL: drift window empty (check timestamps)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
