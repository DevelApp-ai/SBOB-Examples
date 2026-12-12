# iis2shell telemetry corpora (scenario E, M13 / issue #35)

Two committed JSONL corpora in the Wazuh windows shape
(`{"win":{"system":{...},"eventdata":{...}}}`), replayed against the transpiled
`sbobs/workload/iis-w3wp.yaml` bundle by the `iis-detection` lane.

## Provenance

- `iis-benign.win.jsonl` — synthetic benign corpus: IIS/w3wp startup and normal
  `lab.aspx` request traffic (EIDs 1, 3, 11). **Expected: fully silent.**
- `iis-drift.win.jsonl` — synthetic post-exploit corpus mirroring what NemesIIS
  (CVE-2026-142748) achieves in `w3wp.exe` on a vulnerable host:
  | event | EID | expectation |
  |---|---|---|
  | `cmd.exe /c whoami > C:\Windows\Temp\pwned.txt` | 1 | fires **100616** (exec image drift) |
  | `w3wp.exe` child with undeclared `-childproc` args | 1 | fires **100606** (args drift) |
  | FileCreate `C:\inetpub\wwwroot\shell.aspx` | 11 | **expected silent** (TDS 8.2: Sysmon EID 11 is flag-blind on the windows path rule; exec drift catches one step later) |
  | FileCreate `C:\Windows\Temp\pwned.txt` | 11 | fires **100626** (opens drift) |
  | NetworkConnect `127.0.0.1:4445` (initiated) | 3 | fires **100636** (egress drift) |
  | DnsQuery `c2.stand-in.invalid` | 22 | **expected silent** (no `dnsNames` declared, no DNS rule in bundle) |

- Sustained rules (100617 / 100627 / 100637, `frequency="8" timeframe="120"`) are proven
  by replaying the drift corpus 8x through one logtest session
  (`sbob-repo/scripts/logtest-win-replay.py` reuses the session token).

## Safety boundary

Loopback-only sink, synthetic credentials, zero non-loopback sockets. Every egress
peer in the corpora is `127.0.0.1` or the declared internal backend `10.96.100.50`;
`harness/check_capture_win.py` enforces this on every captured file.

## Live capture

The `iis-lab` job on `windows-2025` runs the lab on the disposable runner VM itself:
Sysmon 4.90 installs as a **host service** (it cannot run inside a process-isolated
Windows container — no SCM, `StartServiceCtrlDispatcher failed` — and GitHub-hosted
runners have no nested virtualization for Hyper-V isolation), IIS + ASP.NET 4.8 are
installed on the host via `Install-WindowsFeature`, and the lab pages serve from
`C:\inetpub\wwwroot` on port 80. `harness/export-sysmon.py --scope-image w3wp.exe`
scopes the host-wide Sysmon capture to the `w3wp.exe` process subtree (w3wp itself
plus children via `parentImage` / `processGuid`), producing
`telemetry-run/{benign,drift}.win.jsonl`. A pre-patch
`mcr.microsoft.com/dotnet/framework/aspnet:4.8-<pre-20261208>-windowsservercore-*`
container on port 8080 is kept as the NemesIIS PoC **marker leg only** (marker-file
check via `docker exec`, no Sysmon inside). The `replay` job gates on both the
committed corpora and the live capture.
