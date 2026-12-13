# setup-iis.ps1 — phase 2 of the iis2shell lab setup (scenario E, M13, issue #35):
# install Sysmon (pinned curated config) + start the loopback-only sink.
# Runs AFTER the lab container restart (feature state applied). Run via docker exec.
# SBOB-DEMO: lab-only, disposable container, loopback-only.
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'

try {
  Write-Host '=== phase: sysmon ==='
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

  Write-Host '=== phase: loopback-sink ==='
  $sinkScript = @'
$ErrorActionPreference = 'Continue'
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

  Write-Host '=== phase: clear-sysmon-log ==='
  wevtutil cl Microsoft-Windows-Sysmon/Operational | Out-Null

  Write-Host 'SBOB-DEMO setup complete: Sysmon running, loopback sink up'
} catch {
  Write-Host "SETUP-FAILED: $($_.Exception.Message)"
  Write-Host '--- diagnostics ---'
  try { Get-Service Sysmon64 -ErrorAction SilentlyContinue | Out-String | Write-Host } catch {}
  try { Get-ChildItem $lab -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "lab: $($_.Name)" } } catch {}
  try { Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 3 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "sysmon ev: $($_.Id)" } } catch {}
  exit 1
}
