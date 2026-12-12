# NemesIIS (scenario E) detection evidence — issue #35, M13

Lane: `.github/workflows/iis-detection.yml` (corpus increment; the live
windows-2025 harness lands in the follow-up increment).

Workload contract: `sbobs/workload/iis-w3wp.yaml` (slot 6, band 1006xx,
transpiled `--target windows` at SBoB pin `aed72027d34c8007115599c4aeb3f7778285f7cd`
(PR #55, Windows drive-letter path compiler — required for the `C:\` path
declarations; the linux-target lanes keep pin `e0271464`).

## Verdicts

| gate | expected | STAMP |
|---|---|---|
| benign corpus silent | zero drift ids | PASS — run 48950861551, job 150557471262 (2026-12-12, 1m0s): `benign corpus: zero drift alerts` |
| drift corpus | 100616 (exec image), 100606 (args), 100626 (file create), 100636 (egress), 100607 (dns) | PASS — same run: all five ids fired (`id=100616/100606/100626/100636/100607` in corpus-drift-gate.log) |
| sustained (8-in-120s, one session) | 100617 / 100627 / 100637 | PASS — same run: all three fired (8-in-120s notices) |
| webshell drop to wwwroot | expected-SILENT on Windows (EID 11 flag-blind, TDS 8.2) — recorded, caught via exec drift one step later | (structural, no run needed) |

Run URL: https://github.com/DevelApp-ai/SBOB-Examples/actions/runs/48950861551
(PR #42, squash-merged as d38a893d98142bf5a8c3566c1ad5601044e63e03; head at merge:
38aec3342320fbbc8e3bbf7304ecb3911c54e81e). Lane artifacts: `iis-detection-evidence`
upload-artifact bundle of that run (transpile log, gate logs, ossec.conf, staging,
checksums, manifest).

Lane hardening in the same PR (M6/lab-validate lessons): manager container
started with `--ulimit nofile=458752:458752 --cap-add=SYS_RESOURCE` (fallback:
cap-only, then plain, with docker diagnostics), `chown wazuh:wazuh` of
rules/decoders/lists/ossec.conf after install (CDB lists auto-compile to `.cdb`
at load and need wazuh-writable list dirs), silent `wazuh-analysisd -t` gate
before the restart, anchored 90s `analysisd is running` poll after it, and
`::error` annotations carrying ossec.log error lines as the readback channel
(job logs are sign-in gated).
