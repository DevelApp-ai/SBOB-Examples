# capture-live.ps1 — export a window of the lab's NATIVE security telemetry as
# {"win": {...}} JSONL in the Sysmon EID 1/11/3 shape the windows rules read.
#
# Process-isolated containers cannot load the Sysmon driver, so the live lane
# reconstructs the event shapes from the Security event log (4688 process
# creation, 4663 audited file write) plus the loopback sink's accept log, and
# records provenance per event in eventdata.srcEvent (4688 | 4663 |
# sink-accept). Scope: the declared workload process tree (w3wp.exe and its
# descendants), matching the iis-w3wp SBoB contract ("the contract below is
# what post-RCE w3wp.exe behavior drifts against"); harness/runner processes
# outside that tree are out of scope, same as non-workload tooling on a
# production agent host.
#
# Usage: capture-live.ps1 -SinceRecordId <n> -SinkSinceLine <n> -Out <file.win.jsonl>
# SBOB-DEMO lab use only (scenario E, issue #35).
param(
  [Parameter(Mandatory = $true)][long]$SinceRecordId,
  [Parameter(Mandatory = $true)][long]$SinkSinceLine,
  [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
$secChannel = 'Security'

function lc([string]$s) { if ($s.Length -gt 1) { $s.Substring(0, 1).ToLower() + $s.Substring(1) } else { $s.ToLower() } }
function hexdec([string]$h) { try { [string][Convert]::ToInt64($h, 16) } catch { $h } }

# --- Security events after SinceRecordId (4688 + 4663 only) ------------------
$query = "<QueryList><Query Id='0' Path='$secChannel'><Select Path='$secChannel'>*[System[EventRecordID &gt; $SinceRecordId]]</Select></Query></QueryList>"
$events = @(Get-WinEvent -FilterXml $query -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4688 -or $_.Id -eq 4663 })

# --- map 4688 -> EID 1 shape, 4663 -> EID 11 shape ----------------------------
$mapped = @()
foreach ($e in $events) {
  $x = [xml]$e.ToXml()
  $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[(lc $n.Name)] = [string]$n.'#text' }
  if ($e.Id -eq 4688) {
    $mapped += [pscustomobject][ordered]@{
      eid = '1'; srcEvent = '4688'
      image = $d['newProcessName']; commandLine = $d['commandLine']
      processId = (hexdec $d['newProcessId']); parentImage = $d['parentProcessName']
      parentProcessId = (hexdec $d['processId'])
      user = ($d['subjectDomainName'] + '\' + $d['subjectUserName'])
      recordId = $e.RecordId; time = $e.TimeCreated.ToUniversalTime().ToString('o')
    }
  } elseif ($e.Id -eq 4663) {
    $mapped += [pscustomobject][ordered]@{
      eid = '11'; srcEvent = '4663'
      image = $d['processName']; targetFilename = $d['objectName']
      processId = (hexdec $d['processId']); accessMask = $d['accessMask']
      recordId = $e.RecordId; time = $e.TimeCreated.ToUniversalTime().ToString('o')
    }
  }
}

# --- sink accept log -> EID 3 shape ------------------------------------------
if (Test-Path "$lab\telemetry\sink.log") {
  $all = @(Get-Content "$lab\telemetry\sink.log")
  if ($all.Count -gt $SinkSinceLine) {
    foreach ($l in $all[$SinkSinceLine..($all.Count - 1)]) {
      try {
        $j = $l | ConvertFrom-Json
        $mapped += [pscustomobject][ordered]@{
          eid = '3'; srcEvent = 'sink-accept'
          image = $j.image; processId = [string]$j.processId
          destinationIp = $j.destinationIp; destinationPort = [string]$j.destinationPort
          initiated = 'true'; protocol = '6'
          recordId = 0; time = $j.time
        }
      } catch {}
    }
  }
}

# --- scope to the w3wp process tree ------------------------------------------
$w3wpRe = '(?i)\\w3wp\.exe$'
$eid1 = @($mapped | Where-Object { $_.eid -eq '1' })
$tree = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($p in $eid1) { if ($p.image -match $w3wpRe) { [void]$tree.Add([string]$p.processId) } }
$changed = $true
while ($changed) {
  $changed = $false
  foreach ($p in $eid1) {
    if ($tree.Contains([string]$p.parentProcessId) -and -not $tree.Contains([string]$p.processId)) {
      [void]$tree.Add([string]$p.processId); $changed = $true
    }
  }
}
$scoped = @()
foreach ($m in $mapped) {
  if ($m.eid -eq '1') {
    if (($m.image -match $w3wpRe) -or $tree.Contains([string]$m.parentProcessId)) { $scoped += $m }
  } else {
    if ($tree.Contains([string]$m.processId)) { $scoped += $m }
  }
}

function ToWinJson($m) {
  $sys = [ordered]@{
    providerName   = 'Microsoft-Windows-Security-Auditing'
    eventID        = $m.eid
    level          = '4'
    timeCreated    = $m.time
    eventRecordID  = [string]$m.recordId
    channel        = 'Security'
    computer       = $env:COMPUTERNAME
  }
  $ed = [ordered]@{}
  foreach ($k in $m.Keys) {
    if ($k -notin @('eid', 'recordId', 'time')) { $ed[$k] = [string]$m[$k] }
  }
  ([pscustomobject][ordered]@{ win = [ordered]@{ system = $sys; eventdata = $ed } } | ConvertTo-Json -Depth 8 -Compress)
}
$lines = foreach ($m in $scoped) { ToWinJson $m }
if ($lines) { $lines | Set-Content -Path $Out -Encoding UTF8 } else { @() | Set-Content -Path $Out -Encoding UTF8 }
Write-Host "captured $($scoped.Count) scoped events (w3wp-tree pids: $($tree.Count)) after Security record $SinceRecordId -> $Out"
$maxId = 0
foreach ($e in $events) { if ($e.RecordId -gt $maxId) { $maxId = $e.RecordId } }
Write-Host "HWM=$maxId"
