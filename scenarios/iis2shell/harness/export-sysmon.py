#!/usr/bin/env python3
"""Export Sysmon operational events to the Wazuh windows JSON shape and split the
capture into benign / drift windows by wall-clock time.

Usage:
  export-sysmon.py --outdir telemetry-run --benign-start "<t0>" --benign-end "<t1>" \
      --drift-start "<t2>" --drift-end "<t3>" [--raw-file sysmon-dump.xml] \
      [--scope-image w3wp.exe]

Input is `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:XML /c:100000 /rd:true`
(wevtutil qe supports only XML/text formats — NOT /f:json) or the --raw-file copy.
Emits:
  <outdir>/benign.win.jsonl   events with EID in {1,3,10,11,22} in [benign-start, benign-end]
  <outdir>/drift.win.jsonl    same filter in [drift-start, drift-end]
  <outdir>/all.win.jsonl      everything captured (provenance)

--scope-image (scenario E): the lane runs Sysmon on the disposable runner HOST, so
the raw capture is host-wide. With --scope-image w3wp.exe only the w3wp.exe process
subtree is kept: events whose image OR parentImage basename is the scope, plus
events from any child process (matched by processGuid/processId collected from EID 1
events whose parentImage is the scope) — so a cmd.exe child's EID 11/3 events are
kept even though those event types carry no parentImage field.

Wazuh windows decoder shape (wazuh ruleset decoders for windows):
  {"win": {"system": {"providerName": ..., "eventID": "...", "timeCreated": ...,
                      "eventRecordID": ..., "channel": ..., "computer": ..., "level": ...},
           "eventdata": {<lowercase-first key>: value, ...}}}
"""
import argparse
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

EIDS = {"1", "3", "10", "11", "22"}


def parse_ts(s: str) -> datetime:
    # wevtutil emits e.g. 2026-12-09T10:15:30.1234567Z (7 fractional digits, UTC)
    s = s.strip()
    if "." in s:
        head, rest = s.split(".", 1)
        frac = ""
        tz = ""
        for i, ch in enumerate(rest):
            if ch in "+-Z" and i > 0 and not rest[i - 1].isdigit():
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


def local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def decode_bytes(b: bytes) -> str:
    """wevtutil output redirected to a file can come out UTF-16 (observed even byte
    counts on the windows runner), so detect the encoding instead of assuming UTF-8."""
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return b.decode("utf-16")
    if b[:512].count(0) > 20:
        enc = "utf-16-le" if (len(b) > 1 and b[1] == 0) else "utf-16-be"
        return b.decode(enc, errors="replace")
    return b.decode("utf-8-sig", errors="replace")


def parse_wevtutil_xml(raw: str) -> list[dict]:
    """Convert wevtutil /f:XML output into the rec dicts to_wazuh_event expects.

    wevtutil can emit several concatenated <Events> documents (paging with /c + /rd),
    so parse each <Event ...>...</Event> block individually instead of one root parse.
    """
    import re
    raw = raw.lstrip("\ufeff")
    blocks = re.findall(r"<Event\b.*?</Event\s*>", raw, flags=re.S)
    events = []
    for block in blocks:
        ev = ET.fromstring(block)
        rec = {"System": {}, "EventData": {}}
        for child in ev:
            ln = local(child.tag)
            if ln == "System":
                for sc in child:
                    sln = local(sc.tag)
                    if sln == "Provider":
                        rec["System"]["Provider"] = {"@Name": sc.get("Name", ""), "Guid": sc.get("Guid", "")}
                    elif sln == "EventID":
                        rec["System"]["EventID"] = (sc.text or "").strip()
                    elif sln == "TimeCreated":
                        rec["System"]["TimeCreated"] = {"@SystemTime": sc.get("SystemTime", "")}
                    elif sln == "Security":
                        rec["System"]["Security"] = {"@UserID": sc.get("UserID", "")}
                    elif sln == "Execution":
                        rec["System"]["Execution"] = {"@ProcessID": sc.get("ProcessID", ""), "@ThreadID": sc.get("ThreadID", "")}
                    else:
                        rec["System"][sln] = (sc.text or "").strip()
            elif ln == "EventData":
                data = []
                for d in child:
                    if local(d.tag) == "Data":
                        data.append({"@Name": d.get("Name", ""), "#text": d.text or ""})
                rec["EventData"] = {"Data": data}
        events.append(rec)
    return events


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


def basename(p: str) -> str:
    return (p or "").replace("/", "\\").split("\\")[-1].lower()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--benign-start", required=True)
    ap.add_argument("--benign-end", required=True)
    ap.add_argument("--drift-start", required=True)
    ap.add_argument("--drift-end", required=True)
    ap.add_argument("--raw-file", default="", help="wevtutil /f:XML output (default: query wevtutil directly)")
    ap.add_argument("--scope-image", default="", help="keep only this process's subtree (e.g. w3wp.exe)")
    args = ap.parse_args()

    if args.raw_file:
        raw = decode_bytes(open(args.raw_file, "rb").read())
    else:
        out = subprocess.run(
            ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/f:XML", "/c:100000", "/rd:true"],
            capture_output=True)
        if out.returncode != 0:
            print(f"FAIL: wevtutil export rc={out.returncode}: {decode_bytes(out.stderr)[:400]}", file=sys.stderr)
            return 1
        raw = decode_bytes(out.stdout)

    if raw.lstrip("\ufeff").strip().startswith("<"):
        events = parse_wevtutil_xml(raw)
    else:
        try:
            events = json.loads(raw)
        except json.JSONDecodeError:
            events = [json.loads(l) for l in raw.splitlines() if l.strip().startswith("{")]
        if isinstance(events, dict):
            events = [events]
    print(f"parsed {len(events)} raw event records from raw input")

    scope = args.scope_image.strip().lower()
    child_guids: set[str] = set()
    child_pids: set[str] = set()
    wazuh_events = []
    for rec in events:
        ev = to_wazuh_event(rec)
        if ev is None:
            continue
        wazuh_events.append(ev)
        if scope and ev["win"]["system"]["eventID"] == "1":
            ed = ev["win"]["eventdata"]
            if basename(ed.get("parentImage")) == scope:
                if ed.get("processGuid"):
                    child_guids.add(ed["processGuid"].lower())
                if ed.get("processId"):
                    child_pids.add(ed["processId"])

    def scoped(ev: dict) -> bool:
        if not scope:
            return True
        ed = ev["win"]["eventdata"]
        if basename(ed.get("image")) == scope:
            return True
        if basename(ed.get("parentImage")) == scope:
            return True
        if ed.get("processGuid", "").lower() in child_guids:
            return True
        if ed.get("processId", "") in child_pids:
            return True
        return False

    b0, b1 = parse_ts(args.benign_start), parse_ts(args.benign_end)
    d0, d1 = parse_ts(args.drift_start), parse_ts(args.drift_end)
    benign, drift, allw = [], [], []
    for ev in wazuh_events:
        if not scoped(ev):
            continue
        line = json.dumps(ev, ensure_ascii=False)
        allw.append(line)
        ts = parse_ts(ev["win"]["system"]["timeCreated"])
        if b0 <= ts <= b1:
            benign.append(line)
        elif d0 <= ts <= d1:
            drift.append(line)

    os.makedirs(args.outdir, exist_ok=True)
    for name, rows in (("benign.win.jsonl", benign), ("drift.win.jsonl", drift), ("all.win.jsonl", allw)):
        with open(os.path.join(args.outdir, name), "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + ("\n" if rows else ""))
    print(f"exported: benign={len(benign)} drift={len(drift)} all={len(allw)} "
          f"(scope={scope or 'none'}, {len(child_pids)} child pids of {scope or '-'})")
    if not benign:
        print("FAIL: benign window empty (check timestamps)", file=sys.stderr)
        return 1
    if not drift:
        print("FAIL: drift window empty (check timestamps)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
