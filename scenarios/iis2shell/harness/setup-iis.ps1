
# setup-iis.ps1 - phase 2 of the iis2shell lab setup (scenario E, M13, issue #35):
# arm native process-creation auditing (Security 4688 with command line) and
# start the loopback-only sink. Runs AFTER the lab container restart.
#
# WHY NOT SYSMON: process-isolated Windows containers cannot load the Sysmon
# kernel driver (Sysmon64 -i fails with "service installation failed"), and
# GitHub-hosted runners do not support Hyper-V isolation. The live lane
# therefore reconstructs the Sysmon EID 1/3/11 win-event shapes from native
# sources - Security 4688 (process creation), an FS scan of the watched dirs
# (file creates), and the sink's own accept log (loopback connects) - with
# per-event provenance (eventdata.srcEvent) in capture-live.ps1.
#
# SBOB-DEMO: lab-only, disposable container, loopback-only. Run via docker exec.
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'

try {
  Write-Host '=== phase: audit-policy ==='
  # process creation with command line (Security 4688)
  auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
  New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreation' -Force | Out-Null
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreation' -Name 'IncludeCommandLine' -Value 1 -Type DWord
  Write-Host 'auditpol Process Creation=Success + IncludeCommandLine=1 set'
  auditpol /get /subcategory:"Process Creation" | Out-String | Write-Host

  Write-Host '=== phase: egress lockdown (TDS Sec. 4 enforcement) ==='
  # The lab container is loopback-only BY CONSTRUCTION, so the
  # run-behaviors.ps1 safety assertion ('zero non-loopback sockets') is
  # physically true and cannot false-positive on OS background traffic.
  # Run 49432773899 aborted on a Windows Update socket to 23.15.3.136:80
  # owned by a system pid. Windows Firewall cmdlets are unusable in
  # process-isolated containers (MpsSvc/RPC endpoint mapper is absent - run
  # 49713246991), so enforce at the routing layer instead: delete the default
  # route. Nothing non-loopback can route, loopback is unaffected.
  foreach ($svc in @('wuauserv', 'bits', 'DiagTrack', 'WaaSMedicSvc', 'dmwappushservice')) {
    try { Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue } catch {}
    try { Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue } catch {}
  }
  # Remove every non-loopback/non-multicast route. Use the NetTCPIP cmdlets
  # (never native route.exe under $ErrorActionPreference='Stop': its stderr
  # text 'The route deletion failed: Element not found.' becomes a terminating
  # ErrorRecord in Windows PowerShell 5.1 - run 49714349338 died here). Each
  # removal is best-effort; the leak probe below is the real gate.
  $removed = 0
  try {
    Get-NetRoute -ErrorAction SilentlyContinue | Where-Object {
      $p = [string]$_.DestinationPrefix
      ($p -notmatch '^(127\.|::1/|224\.|ff02::|ff00::|255\.255\.255\.255/)')
    } | ForEach-Object {
      try { Remove-NetRoute -InputObject $_ -Confirm:$false -ErrorAction Stop; $script:removed++ }
      catch { Write-Host ("route remove best-effort failed: $($_.DestinationPrefix) - $($_.Exception.Message)") }
    }
  } catch { Write-Host "Get-NetRoute unavailable ($($_.Exception.Message)); falling back to route.exe via cmd /c" }
  if ($removed -eq 0) {
    foreach ($line in @(cmd /c 'route print -4 2^>nul')) {
      if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\d+\s*
  Write-Host '=== phase: loopback-sink ==='
  New-Item -ItemType Directory -Force -Path "$lab\telemetry" | Out-Null
  $sinkScript = @'
$ErrorActionPreference = 'Continue'
$log = 'C:\sbob-lab\telemetry\sink.log'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8443)
$l.Start()
while ($true) {
  $c = $l.AcceptTcpClient()
  $remote = $c.Client.RemoteEndPoint
  $owner = $null; $ownerPath = $null
  try {
    $conn = Get-NetTCPConnection -RemoteAddress 127.0.0.1 -RemotePort 8443 -State Established -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($conn) { $owner = $conn.OwningProcess; $p = Get-Process -Id $owner -ErrorAction SilentlyContinue; if ($p) { $ownerPath = $p.Path } }
  } catch {}
  $rec = [ordered]@{ time = (Get-Date).ToUniversalTime().ToString('o'); destinationIp = $remote.Address.ToString(); destinationPort = 8443; processId = $owner; image = $ownerPath }
  ([pscustomobject]$rec | ConvertTo-Json -Compress) | Add-Content -Path $log -Encoding UTF8
  try {
    $s = $c.GetStream(); $r = New-Object System.IO.StreamReader($s); $null = $r.ReadLine()
    $w = New-Object System.IO.StreamWriter($s); $w.WriteLine('SBOB-DEMO sink receipt'); $w.Flush()
  } catch {}
  $c.Close()
}
'@
  $sinkScript | Set-Content -Path "$lab\sink.ps1" -Encoding UTF8
  Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $lab\sink.ps1" -WindowStyle Hidden
  Start-Sleep -Seconds 2
  $ok = $false
  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 8443); $ok = $true; $c.Close() } catch {}
  Write-Host "loopback sink on 127.0.0.1:8443 up: $ok"
  if (-not $ok) { throw 'loopback sink did not come up on 127.0.0.1:8443' }

  Write-Host '=== phase: cookieless-filter engagement probe ==='
  # If aspnet_filter.dll is loaded, it strips the /(X(A))/ cookieless token and
  # Default.aspx is served (200). 404 means the filter did not run - the NemesIIS
  # request shape would then die with 400 colon/maxUrlLength before compilation.
  try {
    $c = New-Object System.Net.Sockets.TcpClient
    $c.Connect('127.0.0.1', 80)
    $s = $c.GetStream()
    $req = [System.Text.Encoding]::ASCII.GetBytes("GET /(X(A))/Default.aspx HTTP/1.1`r`nHost: 127.0.0.1`r`nUser-Agent: sbob-demo-filter-probe`r`nConnection: close`r`n`r`n")
    $s.Write($req, 0, $req.Length)
    $buf = New-Object byte[] 65536
    $resp = New-Object System.Text.StringBuilder
    while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { [void]$resp.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) }
    $c.Close()
    $full = $resp.ToString()
    Write-Host ('filter probe /(X(A))/Default.aspx -> ' + ($full -split "`r`n")[0] + '  (200 = aspnet_filter stripped the cookieless token; 404 = it did not)')
  } catch { Write-Host "filter probe failed: $($_.Exception.Message)" }

  Write-Host '=== phase: clear-security-log ==='
  wevtutil cl Security | Out-Null
  # drop the harness's own verify-connect from the sink log so window 0 starts clean
  if (Test-Path "$lab\telemetry\sink.log") { Clear-Content "$lab\telemetry\sink.log" }
  (Get-Date).ToUniversalTime().ToString('o') | Set-Content "$lab\telemetry\window0.utc"

  Write-Host 'SBOB-DEMO setup complete: 4688 auditing armed, loopback sink up'
} catch {
  Write-Host "SETUP-FAILED: $($_.Exception.Message)"
  Write-Host '--- diagnostics ---'
  try { auditpol /get /subcategory:"Process Creation" | Out-String | Write-Host } catch {}
  try { Get-ChildItem $lab -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "lab: $($_.Name)" } } catch {}
  exit 1
}
) {
        $dest = $Matches[1]
        if ($dest -match '^(127\.|224\.|255\.255\.255\.255)
  Write-Host '=== phase: loopback-sink ==='
  New-Item -ItemType Directory -Force -Path "$lab\telemetry" | Out-Null
  $sinkScript = @'
$ErrorActionPreference = 'Continue'
$log = 'C:\sbob-lab\telemetry\sink.log'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8443)
$l.Start()
while ($true) {
  $c = $l.AcceptTcpClient()
  $remote = $c.Client.RemoteEndPoint
  $owner = $null; $ownerPath = $null
  try {
    $conn = Get-NetTCPConnection -RemoteAddress 127.0.0.1 -RemotePort 8443 -State Established -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($conn) { $owner = $conn.OwningProcess; $p = Get-Process -Id $owner -ErrorAction SilentlyContinue; if ($p) { $ownerPath = $p.Path } }
  } catch {}
  $rec = [ordered]@{ time = (Get-Date).ToUniversalTime().ToString('o'); destinationIp = $remote.Address.ToString(); destinationPort = 8443; processId = $owner; image = $ownerPath }
  ([pscustomobject]$rec | ConvertTo-Json -Compress) | Add-Content -Path $log -Encoding UTF8
  try {
    $s = $c.GetStream(); $r = New-Object System.IO.StreamReader($s); $null = $r.ReadLine()
    $w = New-Object System.IO.StreamWriter($s); $w.WriteLine('SBOB-DEMO sink receipt'); $w.Flush()
  } catch {}
  $c.Close()
}
'@
  $sinkScript | Set-Content -Path "$lab\sink.ps1" -Encoding UTF8
  Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $lab\sink.ps1" -WindowStyle Hidden
  Start-Sleep -Seconds 2
  $ok = $false
  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 8443); $ok = $true; $c.Close() } catch {}
  Write-Host "loopback sink on 127.0.0.1:8443 up: $ok"
  if (-not $ok) { throw 'loopback sink did not come up on 127.0.0.1:8443' }

  Write-Host '=== phase: cookieless-filter engagement probe ==='
  # If aspnet_filter.dll is loaded, it strips the /(X(A))/ cookieless token and
  # Default.aspx is served (200). 404 means the filter did not run - the NemesIIS
  # request shape would then die with 400 colon/maxUrlLength before compilation.
  try {
    $c = New-Object System.Net.Sockets.TcpClient
    $c.Connect('127.0.0.1', 80)
    $s = $c.GetStream()
    $req = [System.Text.Encoding]::ASCII.GetBytes("GET /(X(A))/Default.aspx HTTP/1.1`r`nHost: 127.0.0.1`r`nUser-Agent: sbob-demo-filter-probe`r`nConnection: close`r`n`r`n")
    $s.Write($req, 0, $req.Length)
    $buf = New-Object byte[] 65536
    $resp = New-Object System.Text.StringBuilder
    while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { [void]$resp.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) }
    $c.Close()
    $full = $resp.ToString()
    Write-Host ('filter probe /(X(A))/Default.aspx -> ' + ($full -split "`r`n")[0] + '  (200 = aspnet_filter stripped the cookieless token; 404 = it did not)')
  } catch { Write-Host "filter probe failed: $($_.Exception.Message)" }

  Write-Host '=== phase: clear-security-log ==='
  wevtutil cl Security | Out-Null
  # drop the harness's own verify-connect from the sink log so window 0 starts clean
  if (Test-Path "$lab\telemetry\sink.log") { Clear-Content "$lab\telemetry\sink.log" }
  (Get-Date).ToUniversalTime().ToString('o') | Set-Content "$lab\telemetry\window0.utc"

  Write-Host 'SBOB-DEMO setup complete: 4688 auditing armed, loopback sink up'
} catch {
  Write-Host "SETUP-FAILED: $($_.Exception.Message)"
  Write-Host '--- diagnostics ---'
  try { auditpol /get /subcategory:"Process Creation" | Out-String | Write-Host } catch {}
  try { Get-ChildItem $lab -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "lab: $($_.Name)" } } catch {}
  exit 1
}
) { continue }
        cmd /c "route delete $dest mask $Matches[2] >nul 2>&1"
      }
    }
    cmd /c 'route delete 0.0.0.0 mask 0.0.0.0 >nul 2>&1'
    cmd /c 'route delete ::/0 >nul 2>&1'
  }
  Write-Host "non-loopback routes removed: $removed"
  route print | Out-String | Write-Host
  $leak = $false
  try {
    $c = New-Object System.Net.Sockets.TcpClient
    $ar = $c.BeginConnect('23.15.3.136', 80, $null, $null)
    $done = $ar.AsyncWaitHandle.WaitOne(5000, $false)
    if ($done -and $c.Connected) { $leak = $true }
    $c.Close()
  } catch {}
  if (-not $leak) { Write-Host 'egress probe to 23.15.3.136:80 unroutable (expected)' }
  if ($leak) { throw 'TDS Sec. 4: non-loopback egress is still possible in the lab container' }
  Write-Host 'egress lockdown active: non-loopback routes removed, loopback unaffected'
  Write-Host '=== phase: loopback-sink ==='
  New-Item -ItemType Directory -Force -Path "$lab\telemetry" | Out-Null
  $sinkScript = @'
$ErrorActionPreference = 'Continue'
$log = 'C:\sbob-lab\telemetry\sink.log'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8443)
$l.Start()
while ($true) {
  $c = $l.AcceptTcpClient()
  $remote = $c.Client.RemoteEndPoint
  $owner = $null; $ownerPath = $null
  try {
    $conn = Get-NetTCPConnection -RemoteAddress 127.0.0.1 -RemotePort 8443 -State Established -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($conn) { $owner = $conn.OwningProcess; $p = Get-Process -Id $owner -ErrorAction SilentlyContinue; if ($p) { $ownerPath = $p.Path } }
  } catch {}
  $rec = [ordered]@{ time = (Get-Date).ToUniversalTime().ToString('o'); destinationIp = $remote.Address.ToString(); destinationPort = 8443; processId = $owner; image = $ownerPath }
  ([pscustomobject]$rec | ConvertTo-Json -Compress) | Add-Content -Path $log -Encoding UTF8
  try {
    $s = $c.GetStream(); $r = New-Object System.IO.StreamReader($s); $null = $r.ReadLine()
    $w = New-Object System.IO.StreamWriter($s); $w.WriteLine('SBOB-DEMO sink receipt'); $w.Flush()
  } catch {}
  $c.Close()
}
'@
  $sinkScript | Set-Content -Path "$lab\sink.ps1" -Encoding UTF8
  Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $lab\sink.ps1" -WindowStyle Hidden
  Start-Sleep -Seconds 2
  $ok = $false
  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 8443); $ok = $true; $c.Close() } catch {}
  Write-Host "loopback sink on 127.0.0.1:8443 up: $ok"
  if (-not $ok) { throw 'loopback sink did not come up on 127.0.0.1:8443' }

  Write-Host '=== phase: cookieless-filter engagement probe ==='
  # If aspnet_filter.dll is loaded, it strips the /(X(A))/ cookieless token and
  # Default.aspx is served (200). 404 means the filter did not run - the NemesIIS
  # request shape would then die with 400 colon/maxUrlLength before compilation.
  try {
    $c = New-Object System.Net.Sockets.TcpClient
    $c.Connect('127.0.0.1', 80)
    $s = $c.GetStream()
    $req = [System.Text.Encoding]::ASCII.GetBytes("GET /(X(A))/Default.aspx HTTP/1.1`r`nHost: 127.0.0.1`r`nUser-Agent: sbob-demo-filter-probe`r`nConnection: close`r`n`r`n")
    $s.Write($req, 0, $req.Length)
    $buf = New-Object byte[] 65536
    $resp = New-Object System.Text.StringBuilder
    while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { [void]$resp.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)) }
    $c.Close()
    $full = $resp.ToString()
    Write-Host ('filter probe /(X(A))/Default.aspx -> ' + ($full -split "`r`n")[0] + '  (200 = aspnet_filter stripped the cookieless token; 404 = it did not)')
  } catch { Write-Host "filter probe failed: $($_.Exception.Message)" }

  Write-Host '=== phase: clear-security-log ==='
  wevtutil cl Security | Out-Null
  # drop the harness's own verify-connect from the sink log so window 0 starts clean
  if (Test-Path "$lab\telemetry\sink.log") { Clear-Content "$lab\telemetry\sink.log" }
  (Get-Date).ToUniversalTime().ToString('o') | Set-Content "$lab\telemetry\window0.utc"

  Write-Host 'SBOB-DEMO setup complete: 4688 auditing armed, loopback sink up'
} catch {
  Write-Host "SETUP-FAILED: $($_.Exception.Message)"
  Write-Host '--- diagnostics ---'
  try { auditpol /get /subcategory:"Process Creation" | Out-String | Write-Host } catch {}
  try { Get-ChildItem $lab -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "lab: $($_.Name)" } } catch {}
  exit 1
}
