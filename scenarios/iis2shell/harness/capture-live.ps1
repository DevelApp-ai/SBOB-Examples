
# capture-live.ps1 - export a window of the lab's NATIVE telemetry as
# {"win": {...}} JSONL in the Sysmon EID 1/3/11 shape the windows rules read.
#
# Process-isolated containers cannot load the Sysmon driver, so the live lane
# reconstructs the event shapes from native sources, with per-event provenance
# in eventdata.srcEvent:
#   4688        Security log process creation          -> EID 1
#   sink-accept loopback sink's own accept log         -> EID 3
#   fs-scan     files created/modified in watched dirs -> EID 11
# Scope: the declared workload process tree (w3wp.exe and its descendants),
# matching the iis-w3wp SBoB contract ("the contract below is what post-RCE
# w3wp.exe behavior drifts against"); harness/runner processes outside that
# tree are out of scope, same as non-workload tooling on a production agent
# host. fs-scan EID 11 events carry no pid (filesystem timestamps only), so
# they are scoped by the watched dirs themselves (Temp/inetpub/Framework64).
#
# Usage: capture-live.ps1 -SinceRecordId <n> -SinkSinceLine <n> -SinceTime <iso8601> -Out <file.win.jsonl>
# SBOB-DEMO lab use only (scenario E, issue #35).
param(
  [Parameter(Mandatory = $true)][long]$SinceRecordId,
  [Parameter(Mandatory = $true)][long]$SinkSinceLine,
  [string]$SinceTime = '2000-01-01T00:00:00Z',
  [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
$secChannel = 'Security'

function lc([string]$s) { if ($s.Length -gt 1) { $s.Substring(0, 1).ToLower() + $s.Substring(1) } else { $s.ToLower() } }
function hexdec([string]$h) { try { [string][Convert]::ToInt64($h, 16) } catch { $h } }
# Normalize NT device-path prefixes to the drive-letter form the windows
# rules and the iis-w3wp contract match on. Inside the Hyper-V-isolated lab
# container the Security log reports 4688 process paths as
# \Device\VhdHardDisk{<volume-guid>}\... - the volume GUID is a per-boot
# container artifact, not workload behavior - while the contract (and the
# committed synthetic corpus) use C:\... . Left as-is, every live EID 1 event
# fires execs-drift 100616 (undeclared exec): observed 3x on the live
# benign window in run 53197183258 (2027-01-01). The lab container's system
# volume is C: by construction (setup-iis.ps1) and every watched path
# (inetsrv, Framework64, Temp, inetpub) lives on it. Replaces ALL
# occurrences so a device-path CommandLine token also normalizes.
function normPath([string]$p) {
  if ($p -and $p.StartsWith('\Device\')) {
    $m = [regex]::Match($p, '^\\Device\\[^\\]+\\')
    if ($m.Success) { return $p.Replace($m.Value, 'C:\') }
  }
  return $p
}

# --- Security events after SinceRecordId (4688 only) --------------------------
$query = "<QueryList><Query Id='0' Path='$secChannel'><Select Path='$secChannel'>*[System[EventRecordID &gt; $SinceRecordId]]</Select></Query></QueryList>"
$events = @(Get-WinEvent -FilterXml $query -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4688 })

# --- map 4688 -> EID 1 shape ---------------------------------------------------
$mapped = @()
foreach ($e in $events) {
  $x = [xml]$e.ToXml()
  $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[(lc $n.Name)] = [string]$n.'#text' }
  $mapped += [pscustomobject][ordered]@{
    eid = '1'; srcEvent = '4688'
    image = (normPath $d['newProcessName']); commandLine = (normPath $d['commandLine'])
    processId = (hexdec $d['newProcessId']); parentImage = (normPath $d['parentProcessName'])
    parentProcessId = (hexdec $d['processId'])
    user = ($d['subjectDomainName'] + '\' + $d['subjectUserName'])
    recordId = $e.RecordId; time = $e.TimeCreated.ToUniversalTime().ToString('o')
  }
}

# --- sink accept log -> EID 3 shape ---------------------------------------------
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

# --- fs-scan of watched dirs -> EID 11 shape --------------------------------------
$since = [datetime]::Parse($SinceTime).ToUniversalTime()
$watched = @('C:\Windows\Temp', 'C:\inetpub', 'C:\Windows\Microsoft.NET\Framework64')
foreach ($dir in $watched) {
  if (-not (Test-Path $dir)) { continue }
  Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -ge $since } |
    ForEach-Object {
      $mapped += [pscustomobject][ordered]@{
        eid = '11'; srcEvent = 'fs-scan'
        image = '(fs-scan: no pid on filesystem timestamps)'; targetFilename = $_.FullName
        processId = '0'; accessMask = ''
        recordId = 0; time = $_.LastWriteTimeUtc.ToString('o')
      }
    }
}

$w3wpRe = '(?i)w3wp[.]exe'
$eid1 = @($mapped | Where-Object { $_.eid -eq '1' })
$tree = New-Object 'System.Collections.Generic.HashSet[string]'
# seed from LIVE w3wp processes: the worker's own start event may predate the
# capture window (app pool already running), so window events alone would
# leave the tree empty and filter out every child.
foreach ($wp in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) { [void]$tree.Add([string]$wp.Id) }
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
  } elseif ($m.eid -eq '11' -and $m.srcEvent -eq 'fs-scan') {
    $scoped += $m   # scoped by the watched dirs (no pid available on fs timestamps)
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
  # $m is a [pscustomobject], which has NO .Keys member (that belongs to the
  # OrderedDictionary it was cast from): $m.Keys returned $null, the loop
  # never ran, and EVERY eventdata field (image, targetFilename, initiated,
  # srcEvent, ...) was silently dropped from the exported .win.jsonl. Only
  # the win.system.eventID-keyed base rules could then match - observed on
  # both failed live replays (Dec-16 run 49717434267, Jan-1 run 53063201667):
  # drift window = 48x id=100615 + one id=100625, never the drift rules
  # 100616/100626/100636; benign gate passed vacuously; the loopback safety
  # gate saw no destinationIp at all. The corpus lane stayed green because it
  # replays the committed synthetic corpus, not this script's output.
  # Fix: iterate the PSObject's note properties (order-preserving).
  foreach ($p in $m.PSObject.Properties) {
    if ($p.Name -notin @('eid', 'recordId', 'time') -and $null -ne $p.Value) { $ed[$p.Name] = [string]$p.Value }
  }
  ([pscustomobject][ordered]@{ win = [ordered]@{ system = $sys; eventdata = $ed } } | ConvertTo-Json -Depth 8 -Compress)
}
$lines = foreach ($m in $scoped) { ToWinJson $m }
# PS 5.1 Set-Content -Encoding UTF8 writes a BOM, which breaks the
# replay-side json.loads (utf-8) on the first line - write BOM-less.
$outLines = @($lines | Where-Object { $null -ne $_ })
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllLines($Out, [string[]]$outLines, $utf8NoBom)
Write-Host "captured $($scoped.Count) scoped events (w3wp-tree pids: $($tree.Count)) after Security record $SinceRecordId -> $Out"
$maxId = 0
foreach ($e in $events) { if ($e.RecordId -gt $maxId) { $maxId = $e.RecordId } }
Write-Host "HWM=$maxId"
