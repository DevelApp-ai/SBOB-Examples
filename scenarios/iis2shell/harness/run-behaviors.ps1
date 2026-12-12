# run-behaviors.ps1 — scenario E (M13, issue #35): drive the post-exploit
# behavior shapes or the benign leg in the disposable lab container.
# SBOB-DEMO: every drift leg goes through the defanged probe (loopback-only);
# the benign leg is plain loopback request serving + app-pool recycle.
# Harness scripts are staged at C:\sbob-lab\harness by the lane (docker cp).
param(
  [Parameter(Mandatory = $true)][ValidateSet('drift', 'benign')]
  [string]$Mode
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
$harness = 'C:\sbob-lab\harness'

if ($Mode -eq 'drift') {
  # the four post-exploit behaviors as w3wp.exe children, via the exploit probe
  foreach ($leg in @('b1-shell', 'b2-webshell', 'b3-c2', 'b4-staging')) {
    Write-Host "=== drift leg $leg ==="
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$harness\probe-nemesiis.ps1" -Leg $leg -OutMarker "$lab\$leg.marker.txt"
    Start-Sleep -Seconds 2
  }
  # safety assertion (TDS §4 rule 3): zero non-loopback sockets in the window.
  $bad = Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notin @('127.0.0.1', '::1') }
  if ($bad) {
    $bad | ForEach-Object { Write-Host "NON-LOOPBACK SOCKET: $($_.RemoteAddress):$($_.RemotePort)" }
    throw "SAFETY (TDS §4): non-loopback socket observed — aborting"
  }
  Write-Host 'SBOB-DEMO drift legs complete (b1..b4), zero non-loopback sockets'
} else {
  Write-Host '=== benign leg ==='
  Invoke-WebRequest -Uri 'http://127.0.0.1/Default.aspx' -UseBasicParsing -TimeoutSec 15 | Out-Null
  Write-Host 'benign GET /Default.aspx OK'
  & "$env:windir\system32\inetsrv\appcmd.exe" recycle apppool DefaultAppPool | Out-Null
  Start-Sleep -Seconds 3
  Invoke-WebRequest -Uri 'http://127.0.0.1/Default.aspx' -UseBasicParsing -TimeoutSec 15 | Out-Null
  Write-Host 'post-recycle GET OK — benign leg complete'
}
