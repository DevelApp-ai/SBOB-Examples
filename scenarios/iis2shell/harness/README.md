# iis2shell live harness (scenario E, M13 increment — issue #35)

Runs FOR REAL inside a disposable Windows IIS container on a `windows-2025`
runner (lane `.github/workflows/iis-live.yml`, job `live-harness`). The
container image is digest-pinned to a **pre-2026-12-08** build of
`mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2025`
(unpatched .NET Framework — the exploit leg needs it; the digest is the one
recorded in the `sbobs/workload/iis-w3wp.yaml` contract).

## Scripts (all executed via `docker exec` into the lab container)

- `setup-features.ps1` — phase 1 (pre-restart): DISM-enable classic ASP.NET
  (IIS-ASPNET45 + NetFx4-Extended-ASPNET45), drop the default-site probe page
  (`Default.aspx`) and a `web.config` pinning `targetFramework="4.5.2"` into
  `C:\inetpub\wwwroot`, stage a loopback fixture `stage.dll`.
- `setup-iis.ps1` — phase 2 (post-restart): arm Security 4688 process-creation
  auditing with command line, start the loopback-only sink listener
  (127.0.0.1:8443). Sysmon is NOT used: process-isolated containers cannot
  load the Sysmon driver — see capture-live.ps1.
- `probe-nemesiis.ps1` — defanged NemesIIS (CVE-2026-142748) probe: replays
  the public PoC request SHAPE (single GET whose URL path breaks out of the
  unescaped `#ExternalSource("<path>",1)` filename in the VB.NET ASP.NET
  generates; curly quotes/U+2028 in the path, `...` traversal to a WinSxS
  `default.aspx` compiled as VB.NET) ONLY against `http://127.0.0.1/`. The
  injected `Shared Sub New` is a watermarked per-leg payload stub running
  inside w3wp.exe; it never targets or opens a non-loopback socket
  (asserted in-script).
- `run-behaviors.ps1` — the four post-exploit behavior shapes as w3wp.exe
  children, each delivered through the exploit probe: (b1) shell spawn
  `cmd.exe whoami`, (b2) webshell drop into `C:\inetpub\wwwroot`
  (watermarked), (b3) C2 connect to the loopback sink, (b4) staging read from
  the loopback sink written to `C:\Windows\Temp\stage.dll`. Plus the
  benign leg: normal request serving + app-pool recycle. Zero new
  non-loopback sockets asserted.
- `capture-live.ps1` — exports the native-telemetry window since a marker
  (Security 4688 -> EID 1, sink accept log -> EID 3, fs-scan of the watched
  dirs -> EID 11, per-event `srcEvent` provenance) and emits one
  `{"win": {...}}` JSON object per line (the proven replay shape of
  `telemetry/*.win.jsonl`, replayed by SBoB `scripts/logtest-win-replay.py`
  with `log_format=json`).

## Lab determinism notes

- The probe encodes the request path exactly like the public PoC
  (dinosn/CVE-2026-142748): raw ASCII punctuation in the path (the smuggled
  colon included), only space/#/%/</> percent-encoded, curly quotes and U+2028
  as %XX UTF-8. Over-encoding breaks the cookieless stale-pointer Request.Path
  collapse and the server answers 400 before compiling anything.
- setup-features.ps1 drops a web.config into the lab wwwroot pinning
  httpRuntime targetFramework="4.5.2" so legacy path handling (the vulnerable
  normalization) is deterministically ON in the lab container.

## Safety boundary (TDS §4 hard rules — enforced, not just stated)

1. The exploit probe targets `http://127.0.0.1/` only; the script refuses any
   non-loopback target.
2. The C2 leg connects to the in-container loopback sink only; an in-script
   assertion fails the run if any non-loopback socket is observed.
3. All payloads carry a `SBOB-DEMO` watermark and write only inside the
   disposable container.
4. Synthetic fixtures only; no real credentials exist anywhere in the repo.

## Outputs

`C:\sbob-lab\telemetry\iis-live-benign.win.jsonl` and
`iis-live-drift.win.jsonl` — copied out of the container by the lane and
uploaded as the `iis-live-telemetry` artifact; the `replay` job (ubuntu)
transpiles the windows bundle at the pinned SBoB SHA and replays both windows
through wazuh-manager 4.14.6 with the same gates as `iis-detection.yml`.
