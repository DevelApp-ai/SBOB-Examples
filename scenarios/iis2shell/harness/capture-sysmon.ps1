# capture-sysmon.ps1 — export a Sysmon eventchannel window as {"win": {...}}
# JSONL (the proven replay shape of scenarios/iis2shell/telemetry/*.win.jsonl).
# Usage: capture-sysmon.ps1 -SinceRecordId <n> -Out <file.win.jsonl>
# SBOB-DEMO lab use only (scenario E, issue #35).
param(
  [Parameter(Mandatory = $true)][long]$SinceRecordId,
  [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$channel = 'Microsoft-Windows-Sysmon/Operational'

# pull events with RecordID > SinceRecordId via a filtered query
$query = "<QueryList><Query Id='0' Path='$channel'><Select Path='$channel'>*[System[EventRecordID &gt; $SinceRecordId]]</Select></Query></QueryList>"
$events = Get-WinEvent -FilterXml $query -ErrorAction SilentlyContinue
if (-not $events) { Write-Host "no events after record $SinceRecordId"; exit 0 }

function Convert-ToWinJson([System.Diagnostics.Eventing.Reader.EventLogRecord] $e) {
  $x = [xml]$e.ToXml()
  $sys = $x.Event.System
  $lc = { param($s) if ($s.Length -gt 1) { $s.Substring(0,1).ToLower() + $s.Substring(1) } else { $s.ToLower() } }
  $sysObj = [ordered]@{
    providerName   = $sys.Provider.Name
    eventID        = [string]$sys.EventID
    level          = [string]$sys.Level
    timeCreated    = $sys.TimeCreated.SystemTime
    eventRecordID  = [string]$sys.EventRecordID
    channel        = $sys.Channel
    computer       = $sys.Computer
  }
  $ed = [ordered]@{}
  foreach ($d in $x.Event.EventData.Data) { $ed[& $lc $d.Name] = [string]$d.'#text' }
  $win = [ordered]@{ system = $sysObj; eventdata = $ed }
  ([pscustomobject][ordered]@{ win = $win } | ConvertTo-Json -Depth 8 -Compress)
}

$lines = foreach ($e in $events) { Convert-ToWinJson $e }
$lines | Set-Content -Path $Out -Encoding UTF8
Write-Host "captured $($events.Count) events after record $SinceRecordId -> $Out"
# record the high-water mark for the next window
$maxId = ($events | Measure-Object -Property RecordId -Maximum).Maximum
Write-Host "HWM=$maxId"
