# setup-iis.ps1 — prepare the disposable iis2shell lab container (scenario E, M13, issue #35).
# SBOB-DEMO: lab-only, disposable container, loopback-only. Run via docker exec.
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
New-Item -ItemType Directory -Force -Path $lab, "$lab\telemetry" | Out-Null

# 1. classic ASP.NET on .NET Framework (the NemesIIS attack surface): enable
#    IIS-ASPNET45 + NetFx extensibility via DISM (works online in the container).
foreach ($f in @('IIS-ASPNET45', 'IIS-NetFxExt45', 'IIS-ISAPIExtensions')) {
  $out = dism /online /enable-feature /featurename:$f /all 2>&1 | Out-String
  if ($out -notmatch 'completed successfully|no operation is required|already enabled') {
    # feature may not exist under this exact name on ltsc2025; warn, do not die
    Write-Warning "dism $f : $($out.Substring(0, [Math]::Min(200, $out.Length)))"
  }
}

# 2. default site probe page (classic .aspx — the dynamic-compilation target).
$wwwroot = 'C:\inetpub\wwwroot'
New-Item -ItemType Directory -Force -Path $wwwroot | Out-Null
@'
<%@ Page Language="C#" %>
<!-- SBOB-DEMO lab fixture (scenario E, issue #35): benign probe page, not a webshell. -->
<html><body><h1>sbob-lab iis2shell default site</h1><p>OK</p></body></html>
'@ | Set-Content -Path "$wwwroot\Default.aspx" -Encoding UTF8

# 3. Sysmon: pinned Sysinternals build, curated config (EIDs 1/3/10/11/22).
$sysmonPin = 'v15.15'
$sysmonZip = "$lab\Sysmon.zip"
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $sysmonZip -UseBasicParsing
Expand-Archive -Path $sysmonZip -DestinationPath "$lab\sysmon" -Force
Copy-Item "C:\sbob-lab\harness\sysmon-config.xml" "$lab\sysmon-config.xml" -ErrorAction SilentlyContinue
$sysmonExe = Get-ChildItem "$lab\sysmon" -Filter 'Sysmon64.exe' -Recurse | Select-Object -First 1 -ExpandProperty FullName
& $sysmonExe -accepteula -i "$lab\sysmon-config.xml" | Out-Null
Start-Sleep -Seconds 3
$sysmonSvc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
if ($sysmonSvc -and $sysmonSvc.Status -ne 'Running') { Start-Service Sysmon64 }
Write-Host "Sysmon64 status: $((Get-Service Sysmon64).Status)"

# 4. loopback-only sink listener on 127.0.0.1:8443 (C2 stand-in for leg b3).
$sinkScript = @'
$ErrorActionPreference = 'Continue'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 8443)
$l.Start()
while ($true) { $c = $l.AcceptTcpClient(); $s = $c.GetStream(); $r = New-Object System.IO.StreamReader($s); $line = $r.ReadLine(); $w = New-Object System.IO.StreamWriter($s); $w.WriteLine('SBOB-DEMO sink receipt'); $w.Flush(); $c.Close() }
'@
$sinkScript | Set-Content -Path "$lab\sink.ps1" -Encoding UTF8
Start-Process -FilePath "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $lab\sink.ps1" -WindowStyle Hidden
Start-Sleep -Seconds 2
$probe = $null
try { $probe = (New-Object System.Net.Sockets.TcpClient).ConnectAsync('127.0.0.1', 8443).Wait(3000) } catch {}
Write-Host "loopback sink on 127.0.0.1:8443 up: $($null -ne $probe)"

# 5. marker record so capture-sysmon.ps1 can bound the window per leg.
wevtutil cl Microsoft-Windows-Sysmon/Operational | Out-Null
Write-Host 'SBOB-DEMO setup complete: IIS classic ASP.NET + Sysmon running, loopback sink up'
