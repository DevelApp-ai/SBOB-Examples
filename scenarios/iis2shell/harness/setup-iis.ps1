# setup-iis.ps1 — prepare the disposable iis2shell lab container (scenario E, M13, issue #35).
# SBOB-DEMO: lab-only, disposable container, loopback-only. Run via docker exec.
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
New-Item -ItemType Directory -Force -Path $lab, "$lab\telemetry" | Out-Null

function Invoke-Phase([string]$name, [scriptblock]$body) {
  Write-Host "=== phase: $name ==="
  try { & $body }
  catch { Write-Host "PHASE FAILED: $name : $($_.Exception.Message)"; throw }
}

# 1. classic ASP.NET on .NET Framework (the NemesIIS attack surface): enable
#    IIS-ASPNET45 via DISM. DISM runs through cmd /c with the redirect INSIDE
#    cmd, so its stderr never becomes a PowerShell ErrorRecord (which would
#    terminate the script under $ErrorActionPreference='Stop').
Invoke-Phase 'dism-features' {
  $critical = 'IIS-ASPNET45'
  foreach ($f in @('IIS-ASPNET45', 'NetFx4-Extended-ASPNET45', 'IIS-NetFxExt45', 'IIS-ISAPIExtensions')) {
    $out = cmd /c "dism /online /enable-feature /featurename:$f /all 2>&1"
    $ec = $LASTEXITCODE
    $txt = ($out | Out-String)
    if ($ec -eq 0 -or $txt -match 'completed successfully|no operation is required|already enabled') {
      Write-Host "dism $f : OK (exit $ec)"
    } else {
      $short = ($txt.Trim() -replace '\s+', ' ')
      if ($short.Length -gt 240) { $short = $short.Substring(0, 240) }
      if ($f -eq $critical) { throw "critical feature $f failed (exit $ec): $short" }
      Write-Warning "dism $f : exit $ec : $short"
    }
  }
  $st = (cmd /c "dism /online /get-featureinfo /featurename:IIS-ASPNET45 2>&1" | Out-String)
  if ($st -notmatch 'State\s*:\s*Enabled') { throw "IIS-ASPNET45 not Enabled after dism: $($st.Trim() -replace '\s+',' ')" }
  Write-Host 'IIS-ASPNET45: Enabled'
}

# 1b. the WinSxS ASP.NET WebAdmin component the exploit vehicle needs must exist.
Invoke-Phase 'winsxs-webadmin' {
  $d = Get-ChildItem 'C:\Windows\WinSxS' -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^(amd64|x86)_netfx4-aspnet_webadmin_' } |
    Sort-Object Name | Select-Object -First 1
  if (-not $d) { throw 'no WinSxS netfx4-aspnet_webadmin component dir found in the lab container' }
  Write-Host "WinSxS webadmin component: $($d.Name)"
}

# 2. default site probe page (classic .aspx — the dynamic-compilation target).
Invoke-Phase 'default-page' {
  $wwwroot = 'C:\inetpub\wwwroot'
  New-Item -ItemType Directory -Force -Path $wwwroot | Out-Null
  @'
<%@ Page Language="C#" %>
<!-- SBOB-DEMO lab fixture (scenario E, issue #35): benign probe page, not a webshell. -->
<html><body><h1>sbob-lab iis2shell default site</h1><p>OK</p></body></html>
'@ | Set-Content -Path "$wwwroot\Default.aspx" -Encoding UTF8
  & "$env:windir\system32\inetsrv\appcmd.exe" recycle apppool DefaultAppPool | Out-Null
}

# 3. Sysmon: pinned Sysinternals build, curated config (EIDs 1/3/10/11/22).
Invoke-Phase 'sysmon' {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
  $sysmonZip = "$lab\Sysmon.zip"
  Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $sysmonZip -UseBasicParsing
  $sz = (Get-Item $sysmonZip).Length
  Write-Host "Sysmon.zip downloaded: $sz bytes"
  if ($sz -lt 100000) { throw "Sysmon.zip suspiciously small ($sz bytes)" }
  Expand-Archive -Path $sysmonZip -DestinationPath "$lab\sysmon" -Force
  Copy-Item "$lab\harness\sysmon-config.xml" "$lab\sysmon-config.xml" -ErrorAction SilentlyContinue
  $sysmonExe = (Get-ChildItem "$lab\sysmon" -Filter 'Sysmon64.exe' -Recurse | Select-Object -First 1).FullName
  & $sysmonExe -accepteula -i "$lab\sysmon-config.xml" | Out-Null
  Start-Sleep -Seconds 3
  $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Running') { Start-Service Sysmon64 -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
  $st2 = (Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status
  Write-Host "Sysmon64 status: $st2"
  if ($st2 -ne 'Running') { throw "Sysmon64 not Running (status=$st2)" }
}

# 4. loopback-only sink listener on 127.0.0.1:8443 (C2 stand-in for leg b3).
Invoke-Phase 'loopback-sink' {
  $sinkScript = @'
  `$ErrorActionPreference = 'Continue'
  $l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8443)
  $l.Start()
  while ($true) { $c = $l.AcceptTcpClient(); $s = $c.GetStream(); $r = New-Object System.IO.StreamReader($s); $line = $r.ReadLine(); $w = New-Object System.IO.StreamWriter($s); $w.WriteLine('SBOB-DEMO sink receipt'); $w.Flush(); $c.Close() }
'@
  $sinkScript | Set-Content -Path "$lab\sink.ps1" -Encoding UTF8
  Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $lab\sink.ps1" -WindowStyle Hidden
  Start-Sleep -Seconds 2
  $ok = $false
  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', 8443); $ok = $true; $c.Close() } catch {}
  Write-Host "loopback sink on 127.0.0.1:8443 up: $ok"
  if (-not $ok) { throw 'loopback sink did not come up on 127.0.0.1:8443' }
}

# 5. clear the Sysmon channel so capture-sysmon.ps1 can bound the window per leg.
Invoke-Phase 'clear-sysmon-log' {
  wevtutil cl Microsoft-Windows-Sysmon/Operational | Out-Null
}
Write-Host 'SBOB-DEMO setup complete: IIS classic ASP.NET + Sysmon running, loopback sink up'
