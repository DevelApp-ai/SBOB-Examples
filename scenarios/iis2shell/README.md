# Scenario E: NemesIIS (CVE-2026-142748) — first Windows target

Milestone M13, [issue #35](https://github.com/DevelApp-ai/SBOB-Examples/issues/35). Status: scaffold (TDS v1.4); harness + CI lanes land in follow-up PRs.

Planned layout:

```
scenarios/iis2shell/
  harness/     post-exploit behavior scripts run FOR REAL in the disposable
               Windows IIS container (w3wp child shell spawn, webshell drop,
               loopback C2, file staging) + benign run
  telemetry/   captured Sysmon windows from harness runs ({"win": ...} JSONL)
  workload/    iis-w3wp fixture notes (IIS image spec, unpatched .NET build)
  exploit/     NemesIIS request replay against the LAB container only (defanged)
```

Safety: TDS §4 hard rules apply unchanged — loopback-only sink, synthetic
fixtures, zero non-loopback sockets, watermark headers. The exploit is only
ever replayed against the disposable lab container, never external hosts.

Lanes: `iis-detection.yml` (windows-target transpile at SBoB pin `e0271464`,
Sysmon corpus replay through wazuh-manager 4.14.6 via logtest-win-replay.py;
live windows-2025 harness in the follow-up increment) and planned `iis-enforce.yml`
(AppLocker enforcement in anger).

Note: the slot-6 registry entry (`iis-w3wp`) and the workload manifest
`sbobs/workload/iis-w3wp.yaml` are allocated; the harness + CI lanes
(`iis-detection.yml`, `iis-enforce.yml`) land in follow-up PRs, so lanes that
transpile registry workloads are unaffected until then.
