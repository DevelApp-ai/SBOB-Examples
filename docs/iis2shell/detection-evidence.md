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
| benign corpus silent | zero drift ids | (pending first green run) |
| drift corpus | 100616 (exec image), 100606 (args), 100626 (file create), 100636 (egress), 100607 (dns) | (pending first green run) |
| sustained (8-in-120s, one session) | 100617 / 100627 / 100637 | (pending first green run) |
| webshell drop to wwwroot | expected-SILENT on Windows (EID 11 flag-blind, TDS 8.2) — recorded, caught via exec drift one step later | (structural, no run needed) |

Run URL: (pending first green run)
