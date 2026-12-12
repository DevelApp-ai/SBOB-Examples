# iis2shell (NemesIIS / CVE-2026-142748) — detection evidence

Scenario E of the SBoB-Examples registry (slot 6, rule band `1006xx`, workload
`iis-w3wp`). Windows target: pre-auth RCE in IIS + classic ASP.NET on .NET Framework
(WinSxS `aspnet_webadmin` `default.aspx` compiled as VB.NET; injected `Shared Sub New`
runs in `w3wp.exe`). Patched 2026-12-08; exploited in the wild within hours; CISA KEV
2026-12-09.

Sources: [slcyber.io writeup](https://www.slcyber.io/research/nemesiis-writeup),
[dinosn stdlib PoC](https://github.com/dinosn/CVE-2026-142748),
[Ostorlab](https://blog.ostorlab.co/nemesiis-aspnet-pre-auth-rce-cve-2026-142748.html),
[VulnCheck](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis),
[Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet).

## Rule map (transpiled bundle `wazuh/rules/sbob/100600_iis-w3wp_windows.xml`)

| rule | level | signal | fires on |
|---|---|---|---|
| 100605 | base | `<if_sid>61600</if_sid>` (sed root-anchored to `<decoded_as>json</decoded_as>` at install) | any decoded windows event |
| 100615 / **100616** | base / 9 | EID 1 exec base / **image drift** | `cmd.exe` (undeclared image) |
| **100606** | 9 | EID 1 args drift (declared image only) | undeclared args on declared image (`w3wp.exe -drift-args-probe`) |
| 100617 | sustained | exec frequency=8/120s | 8 drift execs in 120s |
| 100625 / **100626** | base / 9 | EID 11 opens base / **drift** | `C:\Windows\Temp\pwned.txt`; `wwwroot\shell.aspx` expected-silent (TDS 8.2) |
| 100627 | sustained | opens frequency=8/120s | 8 drift opens in 120s |
| 100635 / **100636** | base / 9 | EID 3 initiated egress base / **drift** | `127.0.0.1:4445` |
| 100637 | sustained | egress frequency=8/120s | 8 drift egress in 120s |
| 100648 / 100608 | info | ingress / prereq context | — |

Lists: `etc/lists/sbob/iis-w3wp/egress_addrs` (`10.96.100.50/32:internal-app-backend`),
`ingress_addrs`. No DNS rule (no `dnsNames` declared).

## Gates (CI lane `.github/workflows/iis-detection.yml`)

1. **Corpus benign silent** — `iis-benign.win.jsonl` replayed: zero matches in `DRIFT_IDS`.
2. **Corpus drift fires** — `iis-drift.win.jsonl`: 100616, 100606, 100626, 100636.
3. **Sustained** — drift corpus replayed 8x in one logtest session fires 100617/100627/100637.
4. **Live gates** — same assertions on `telemetry-run/` captured from the real Sysmon lab.
5. **Safety** — `check_capture_win.py`: win-shape + zero non-loopback/non-declared egress.

## Lab architecture (recorded deviation)

Sysmon cannot run inside a process-isolated Windows container (service install fails
with `StartServiceCtrlDispatcher failed`; the SysmonDrv driver cannot start there),
and GitHub-hosted `windows-2025` runners have no nested virtualization, so
`--isolation=hyperv` is unavailable. The lane therefore runs the lab on the
disposable runner host itself: Sysmon 4.90 as a host service, IIS + ASP.NET 4.8
installed via `Install-WindowsFeature`, lab pages in `C:\inetpub\wwwroot`, and
`export-sysmon.py --scope-image w3wp.exe` scopes the host-wide capture to the
`w3wp.exe` process subtree. The pre-patch `dotnet/framework/aspnet` container
(port 8080) remains as the PoC marker leg only. The first attempt (Sysmon inside the
container, workflow run 48921581437) failed exactly on the service-dispatcher error
and is recorded here as the reason for the host-capture design.

## STAMP

- Lane: `iis-detection` (windows-2025 host lab + ubuntu replay), workflow run: **PENDING — fill after first green run**
- SBoB pin: `aed72027d34c8007115599c4aeb3f7778285f7cd` (includes PR #55 windows drive-letter path compiler fix, issue #54)
- Lab: Sysmon 4.90 host service on the disposable windows-2025 runner; IIS + ASP.NET 4.8 on the host (port 80); pre-patch `dotnet/framework/aspnet` tag resolved at runtime by `resolve_image.py` for the PoC container (port 8080)
- Captured: **PENDING**
