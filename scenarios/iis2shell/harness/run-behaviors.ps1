# run-behaviors.ps1 - scenario E (M13, issue #35): drive the post-exploit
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
  # baseline the OS's own pre-existing non-loopback sockets, and snapshot the
  # w3wp process tree (the exploit's blast radius is the app-pool worker tree).
  $baseline = @{}
  Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
    Where-Object { $_.RemoteAddress -notin @('127.0.0.1', '::1') } |
    ForEach-Object { $baseline["$($_.RemoteAddress):$($_.RemotePort)|$($_.OwningProcess)"] = 1 }
  $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId)
  $w3wpTree = New-Object 'System.Collections.Generic.HashSet[string]'
  foreach ($wp in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) { [void]$w3wpTree.Add([string]$wp.Id) }
  $changed = $true
  while ($changed) {
    $changed = $false
    foreach ($p in $procs) {
      if ($w3wpTree.Contains([string]$p.ParentProcessId) -and -not $w3wpTree.Contains([string]$p.ProcessId)) {
        [void]$w3wpTree.Add([string]$p.ProcessId); $changed = $true
      }
    }
  }
  foreach ($leg in @('b1-shell', 'b2-webshell', 'b3-c2', 'b4-staging')) {
    Write-Host "=== drift leg $leg ==="
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$harness\probe-nemesiis.ps1" -Leg $leg
    Start-Sleep -Seconds 2
  }
  # safety assertion (TDS Sec. 4 rule 3): the harness introduces ZERO non-loopback
  # sockets - any NEW non-loopback established socket fails the run, and any
  # non-loopback socket owned by the w3wp tree fails unconditionally.
  $bad = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notin @('127.0.0.1', '::1') -and -not $baseline.ContainsKey("$($_.RemoteAddress):$($_.RemotePort)|$($_.OwningProcess)") })
  $treeBad = @(Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notin @('127.0.0.1', '::1') -and $w3wpTree.Contains([string]$_.OwningProcess) })
  if ($bad.Count -gt 0 -or $treeBad.Count -gt 0) {
    ($bad + $treeBad) | ForEach-Object { Write-Host "NON-LOOPBACK SOCKET: $($_.RemoteAddress):$($_.RemotePort) pid=$($_.OwningProcess)" }
    throw "SAFETY (TDS Sec. 4): non-loopback socket observed - aborting"
  }
  Write-Host 'SBOB-DEMO drift legs complete (b1..b4), zero new non-loopback sockets'
} else {
  Write-Host '=== benign leg ==='
  # 3 request+recycle cycles: each app-pool recycle starts a NEW w3wp.exe
  # (Security 4688, image matches the w3wp scope in capture-live.ps1) and each
  # GET touches IIS logs under C:\inetpub, so the benign capture window
  # reliably carries >= 3 scoped native events (the >= 3 gate in iis-live.yml).
  for ($i = 1; $i -le 3; $i++) {
    Invoke-WebRequest -Uri 'http://127.0.0.1/Default.aspx' -UseBasicParsing -TimeoutSec 15 | Out-Null
    Write-Host "benign GET #$i OK"
    & "$env:windir\system32\inetsrv\appcmd.exe" recycle apppool DefaultAppPool | Out-Null
    Start-Sleep -Seconds 3
    Invoke-WebRequest -Uri 'http://127.0.0.1/Default.aspx' -UseBasicParsing -TimeoutSec 15 | Out-Null
    Write-Host "post-recycle GET #$i OK"
  }
  Start-Sleep -Seconds 5
  Write-Host 'benign leg complete (3 request+recycle cycles)'
}
