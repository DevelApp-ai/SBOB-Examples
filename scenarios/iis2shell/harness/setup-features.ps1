# setup-features.ps1 - phase 1 of the iis2shell lab setup (scenario E, M13, issue #35):
# enable classic ASP.NET on .NET Framework via DISM and stage the default probe page.
# Runs BEFORE the container restart; the workflow restarts the lab container
# afterwards so the DISM feature state is applied, then runs setup-iis.ps1
# (Sysmon + loopback sink).
# SBOB-DEMO: lab-only, disposable container, loopback-only. Run via docker exec.
$ErrorActionPreference = 'Stop'
$lab = 'C:\sbob-lab'
New-Item -ItemType Directory -Force -Path $lab, "$lab\telemetry" | Out-Null

# DISM via cmd /c with the redirect INSIDE cmd: its stderr never becomes a
# PowerShell ErrorRecord (which would terminate under $ErrorActionPreference='Stop').
$critical = 'IIS-ASPNET45'
$criticalOk = $false
foreach ($f in @('IIS-ASPNET45', 'IIS-ISAPIExtensions', 'IIS-NetFxExt45', 'NetFx4-Extended-ASPNET45')) {
  $out = cmd /c "dism /online /enable-feature /featurename:$f /all 2>&1"
  $ec = $LASTEXITCODE
  $txt = ($out | Out-String)
  $ok = ($ec -eq 0 -or $txt -match 'completed successfully|no operation is required|already enabled')
  if ($f -eq $critical -and $ok) { $criticalOk = $true }
  Write-Host ("dism {0} : exit {1} : ok={2}" -f $f, $ec, $ok)
}
if (-not $criticalOk) { Write-Host 'SETUP-FEATURES-FAILED: IIS-ASPNET45 did not enable'; exit 1 }

$st = (cmd /c "dism /online /get-featureinfo /featurename:IIS-ASPNET45 2>&1" | Out-String)
Write-Host ("IIS-ASPNET45 state: " + ($st.Trim() -replace '\s+', ' '))

# default site probe page (classic .aspx - the dynamic-compilation target).
$wwwroot = 'C:\inetpub\wwwroot'
New-Item -ItemType Directory -Force -Path $wwwroot | Out-Null
@'
<%@ Page Language="C#" %>
<!-- SBOB-DEMO lab fixture (scenario E, issue #35): benign probe page, not a webshell. -->
<html><body><h1>sbob-lab iis2shell default site</h1><p>OK</p></body></html>
'@ | Set-Content -Path "$wwwroot\Default.aspx" -Encoding UTF8

# Pin the lab site to a pre-4.6.2 target framework so LEGACY PATH HANDLING stays
# ON - the vulnerable path normalization NemesIIS relies on (stock default
# sites target pre-4.6.2 as well; >= 4.6.2 disables it and the request dies
# with 400 "potentially dangerous Request.Path"). SBOB-DEMO lab fixture in the
# disposable container only.
@'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <httpRuntime targetFramework="4.5.2" />
    <compilation debug="false" />
  </system.web>
</configuration>
'@ | Set-Content -Path "$wwwroot\web.config" -Encoding UTF8

# the WinSxS ASP.NET WebAdmin component the exploit vehicle needs (informational;
# probe-nemesiis.ps1 resolves the exact dir at runtime).
$d = Get-ChildItem 'C:\Windows\WinSxS' -Directory -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match '^(amd64|x86)_netfx4-aspnet_webadmin_' } |
  Sort-Object Name | Select-Object -First 1
Write-Host "WinSxS webadmin component: $($d.Name)"

# staging fixture served by the lab site so the b4 certutil staging leg can
# actually fetch over loopback (certutil -urlcache -f http://127.0.0.1/stage.dll)
[System.IO.File]::WriteAllBytes("$wwwroot\stage.dll", [System.Text.Encoding]::ASCII.GetBytes('SBOB-DEMO staging fixture, loopback-only'))

# --- ensure the global ASP.NET cookieless-session ISAPI filter is registered ---
# Stock VMs get it from aspnet_regiis; the mcr iis container image registers the
# ASP.NET extension mapping but can omit the global <isapiFilters> entry for
# aspnet_filter.dll. Without it the /(X(A))/ cookieless rewrite never runs and
# ASP.NET answers 400 "potentially dangerous Request.Path (:)" before any page
# is compiled. CVE-2026-142748 gadget B needs the filter (public PoC README:
# "the default cookieless-session filter" is a stated lab requirement).
$appcmd = "$env:windir\system32\inetsrv\appcmd.exe"
$lst = (& $appcmd list config -section:system.webServer/isapiFilters 2>&1 | Out-String)
Write-Host "isapiFilters before:`n$lst"
if ($lst -notlike '*aspnet_filter*') {
  $fpath = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll"
  $spec = '/+"[name=''ASP.NET_4.0.30319.0'',path=''' + $fpath + ''',enabled=''True'',enableCache=''True'',preCondition=''bitness64'']"'
  & $appcmd set config -section:system.webServer/isapiFilters $spec /commit:apphost 2>&1 | Out-String | Write-Host
  $lst2 = (& $appcmd list config -section:system.webServer/isapiFilters 2>&1 | Out-String)
  Write-Host "isapiFilters after:`n$lst2"
  if ($lst2 -notlike '*aspnet_filter*') { Write-Host 'SETUP-FEATURES-FAILED: could not register aspnet_filter.dll global ISAPI filter'; exit 1 }
  Write-Host 'registered global ISAPI filter ASP.NET_4.0.30319.0 (aspnet_filter.dll, bitness64)'
} else {
  Write-Host 'aspnet_filter.dll global ISAPI filter already present'
}
$ss = (& $appcmd list config -section:system.webServer/sessionState 2>&1 | Out-String)
Write-Host ("sessionState: " + ($ss.Trim() -replace '\s+', ' '))

Write-Host 'SBOB-DEMO features staged (container restart applies the feature state)'
