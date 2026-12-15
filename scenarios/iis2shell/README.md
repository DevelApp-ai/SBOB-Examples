# Scenario E: NemesIIS (CVE-2026-142748) — first Windows target

Milestone M13, [issue #35](https://github.com/DevelApp-ai/SBOB-Examples/issues/35).
Status: corpus increment merged (PR #42, green run 48950861551); live
windows-2025 harness + replay lane landing in PR (iis-live.yml); AppLocker
enforcement lane (iis-enforce.yml) next.

Layout:

```
scenarios/iis2shell/
  harness/     live harness run FOR REAL in the disposable Windows IIS
               container on a windows-2025 runner: setup-iis.ps1 (classic
               ASP.NET + Sysmon + loopback sink), probe-nemesiis.ps1
               (defanged loopback-only #ExternalSource probe),
               run-behaviors.ps1 (b1 shell spawn, b2 webshell drop, b3
               loopback C2, b4 certutil staging + benign leg),
               capture-sysmon.ps1 ({"win": ...} JSONL windows)
  telemetry/   Sysmon JSONL corpora: synthetic (iis-benign/iis-drift
               .win.jsonl, replayed by iis-detection.yml) + live-captured
               windows land here from iis-live.yml runs
  workload/    iis-w3wp fixture notes (IIS image spec, unpatched .NET build)
  exploit/     NemesIIS request replay against the LAB container only (defanged)
```

Safety: TDS §4 hard rules apply unchanged and are enforced in-script —
loopback-only probe target and sink, zero non-loopback sockets asserted in
the container, watermark headers on every payload, synthetic fixtures only.
The exploit is only ever replayed against the disposable lab container, never
external hosts.

Lanes:

- `iis-detection.yml` — windows-target transpile at SBoB pin `aed72027`
  (PR #55 drive-letter path compiler; linux lanes keep `e0271464`),
  synthetic Sysmon corpus replay through wazuh-manager 4.14.6 via
  logtest-win-replay.py. GREEN: run 48950861551 (PR #42, squash d38a893) —
  benign silent; drift 100616/100606/100626/100636/100607; sustained
  100617/100627/100637. Verdicts stamped in docs/iis2shell/detection-evidence.md.
- `iis-live.yml` — live harness on windows-2025 (digest-pinned pre-patch IIS
  container) + live-window replay through the same hardened manager gates.
- `iis-enforce.yml` — planned AppLocker enforcement-in-anger lane.

The slot-6 registry entry (`iis-w3wp`) and the workload manifest
`sbobs/workload/iis-w3wp.yaml` are allocated (PR #37).
