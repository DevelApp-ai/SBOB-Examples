# iis2shell telemetry corpora (scenario E, issue #35)

Synthetic Sysmon JSONL corpora in the {"win": ...} eventchannel shape (the
proven windows replay shape from Software-Bill-of-Behavior test/corpus/*.win.jsonl,
replayed via scripts/logtest-win-replay.py with log_format=json).

- iis-benign.win.jsonl: w3wp.exe start (declared image+args), declared opens
  (wwwroot read, Temporary ASP.NET Files write, inetpub logs write), declared
  egress (10.96.100.50:8080 plus the declared DNS name
  app-backend.web-tier.svc.cluster.local., exercised via EID 22), one inbound
  EID 3 (initiated=false, port 80).
- iis-drift.win.jsonl: the four post-exploit behavior shapes as w3wp children:
  cmd.exe spawn (image drift 100616), powershell.exe spawn (image drift),
  w3wp with undeclared args (args drift 100606), webshell drop to
  C:\\inetpub\\wwwroot\\shell.aspx (expected-SILENT on Windows: EID 11 is
  flag-blind, TDS 8.2, and the path matches the declared wwwroot read —
  recorded, caught one step later via exec drift), file staging to
  C:\\Windows\\Temp\\stage.dll (file drift 100626), loopback C2 stand-in
  127.0.0.1:8443 (egress drift 100636), DNS c2-standin.local. (100607).

Safety: synthetic replay data only — no real C2 address (loopback stand-in),
never executed, zero non-loopback sockets by construction (TDS §4).
Live-captured Sysmon windows from the windows-2025 harness land in this
directory in the follow-up increment.
