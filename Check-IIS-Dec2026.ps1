<#
.SYNOPSIS
    Read-only checker for CVE-2026-142748 (NemesIIS) and CVE-2026-105519 (IIS path-equivalence
    access bypass) on a Windows/IIS host. Checks patch level, exposure conditions and indicators
    of compromise. Changes nothing on the host.

.DESCRIPTION
    Sections:
      1. Patch state     - OS build/UBR vs. Dec 10 2026 OOB fix (CVE-2026-105519),
                           .NET Framework System.Web.dll build vs. Dec 8 2026 fix (CVE-2026-142748),
                           installed KBs, pending reboot.
      2. Exposure        - IIS sites/apps/pools, Forms auth + config access rules (105519),
                           legacy path handling / targetFramework / urlLinePragmas (142748 mitigations),
                           explicit machineKey (rotate if compromised).
      3. Compromise      - NemesIIS Autohunt worm artifacts (scheduled tasks, loader files, hashes,
                           Defender exclusions, DNS cache, network connections), IIS log patterns,
                           w3wp.exe child processes (Security 4688 / Sysmon 1), w3wp crashes,
                           Defender detections, recently changed script files in web roots.

    Sources (Dec 2026): Microsoft Security blog 2026-12-11 (updated 12-15), Tenable FAQ,
    Aikido, CentralCSP. KB numbers and fixed builds come from secondary sources; confirm against
    MSRC for your exact OS before treating a result as final.

.PARAMETER Days
    How far back to scan IIS logs, event logs and web roots. Default 30.

.PARAMETER OutDir
    Where to write the JSON/CSV report. Default: current directory.

.PARAMETER MaxLogMB
    Skip individual IIS log files larger than this many MB. Default 2048.

.PARAMETER SkipLogs
    Skip the IIS log scan (fastest run).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-IIS-Dec2026.ps1 -Days 45 -OutDir C:\IR

.NOTES
    Run elevated. Works on Windows PowerShell 3.0/4.0/5.1 (Server 2012 and later) and PowerShell 7. Exit codes: 0 = no issue found, 1 = vulnerable/exposed,
    2 = possible indicator of compromise found (takes precedence).
#>
#Requires -Version 3.0
[CmdletBinding()]
param(
    [int]$Days = 30,
    [string]$OutDir = (Get-Location).Path,
    [int]$MaxLogMB = 2048,
    [switch]$SkipLogs
)

$ErrorActionPreference = 'Continue'
$Since = (Get-Date).AddDays(-$Days)
$Findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param([string]$Section, [string]$Check, [ValidateSet('OK','INFO','WARN','VULNERABLE','IOC')][string]$Status, [string]$Detail)
    $Findings.Add([pscustomobject]@{ Section = $Section; Check = $Check; Status = $Status; Detail = $Detail })
    $color = switch ($Status) { 'OK' {'Green'} 'INFO' {'Gray'} 'WARN' {'Yellow'} 'VULNERABLE' {'Red'} 'IOC' {'Magenta'} }
    Write-Host ("[{0,-10}] {1}: {2}" -f $Status, $Check, $Detail) -ForegroundColor $color
}

function Get-FileVer([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return [version]("{0}.{1}.{2}.{3}" -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
}

function Expand-Env([string]$s) { if ($s) { [Environment]::ExpandEnvironmentVariables($s) } else { $s } }

function Get-Sha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { return $null } finally { if ($fs) { $fs.Dispose() }; $sha.Dispose() }
}

# Walk a directory tree to a maximum depth without following junctions/symlinks (C:\Users has loops).
function Get-FilesLimited([string]$Path, [int]$MaxDepth, [string[]]$Extensions, [int]$Depth = 0) {
    $items = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    foreach ($i in $items) {
        if ($i.PSIsContainer) {
            if ($Depth -lt $MaxDepth -and -not ($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                Get-FilesLimited -Path $i.FullName -MaxDepth $MaxDepth -Extensions $Extensions -Depth ($Depth + 1)
            }
        } elseif (-not $Extensions -or ($Extensions -contains $i.Extension.ToLower())) { $i }
    }
}

# ---------------------------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------------------------

# CVE-2026-105519: Dec 10 2026 out-of-band OS update. Key = CurrentBuild. Value = minimum UBR.
$Fix105519 = @{
    '14393' = @{ UBR = 9784;  KB = @('KB5143581') }                    # WS2016 / Win10 1607
    '17763' = @{ UBR = 9625;  KB = @('KB5143582') }                    # WS2019 / Win10 1809
    '19044' = @{ UBR = 7943;  KB = @('KB5143583') }                    # Win10 21H2
    '19045' = @{ UBR = 7943;  KB = @('KB5143583') }                    # Win10 22H2 (ESU)
    '20348' = @{ UBR = 6019;  KB = @('KB5143584') }                    # WS2022
    '26100' = @{ UBR = 10251; UBRServer = 34034; KB = @('KB5143579','KB5143587','KB5143580','KB5143588') } # Win11 24H2 / WS2025
    '26200' = @{ UBR = 10251; KB = @('KB5143579','KB5143587') }        # Win11 25H2
    '26300' = @{ UBR = 10251; KB = @('KB5143579','KB5143587') }        # Win11 26H2
    '28000' = @{ UBR = 3782;  KB = @('KB5143578') }                    # Win11 26H1
}

# CVE-2026-142748: Dec 8 2026 .NET Framework updates (any of these present = fix installed).
$Kb142748 = @('KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289','KB5137290',
              'KB5137295','KB5134786','KB5137297','KB5137299','KB5138063')

# NemesIIS Autohunt / exploitation IOCs (Microsoft blog, Dec 15 update). Hashes were taken from a
# summary of that page; confirm against the blog before relying on a hash miss.
$IocHashes = @{
    '3915FFE2F8F9BF922B3C2932BC36567D3502EB3D4EA39C6227EBB178715E5647' = 'NemesIIS loader (iis.exe / iisadmin.exe.exe)'
    '9A58148E4E1C76300BFB963558D0C8A66BEE0A7F8A724EC91B6B3B05C0081B83' = 'NemesIIS loader'
    '02C28D2DC4913434607A15947B93DC7C6185F7009F190BAC8FC648E2D681FD41' = 'NemesIIS Autohunt worm'
    '31DED54B265BFCA16FCF092DE87066E39C57C492A80AD967B5D4CC21998C7AC3' = 'NemesIIS Autohunt worm'
}
$IocDomains  = @('jiancai008.com','zhzy999.net','trustx.cc','vietnam852.com')
$IocIPs      = @('103.169.206.73','177.104.169.18')
$IocFileNames = @('iis.exe','iisadmin.exe','iisadmin.exe.exe','sihosts.exe','dll.exe')
$IocTasks    = @('WinDefUpd','WinDefUpdBoot')

# IIS request-log patterns (case-insensitive). Legitimate cookieless sessions use (S( (A( (F(;
# (X( is not a normal ASP.NET cookieless token.
$LogRegex = New-Object System.Text.RegularExpressions.Regex('\(x\(|/\.\.\?|%2e%2e|%5c%2e%2e|\\\.\.\\|%e2%80%9d|%e2%80%a8|/\.{3,}(/|\?|\s)|winsxs|autohunt|artex-|iispost\.php|' +
                         (($IocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|'),
                         [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled')

# ---------------------------------------------------------------------------------------------
Write-Host "`n=== IIS / ASP.NET checker: CVE-2026-142748 (NemesIIS) + CVE-2026-105519 ===" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME   Lookback: $Days days (since $($Since.ToString('yyyy-MM-dd')))`n"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Add-Finding 'Setup' 'Elevation' 'WARN' 'Not running as Administrator: event logs, Defender and some files will be skipped or incomplete.' }

# ---------------------------------------------------------------------------------------------
# 1. PATCH STATE
# ---------------------------------------------------------------------------------------------
Write-Host "`n--- 1. Patch state ---" -ForegroundColor Cyan

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [string]$cv.CurrentBuild
$ubr = [int]$cv.UBR
$isServer = ($cv.InstallationType -ne 'Client')
Add-Finding 'Patch' 'OS' 'INFO' ("{0} ({1}) build {2}.{3}" -f $cv.ProductName, $cv.DisplayVersion, $build, $ubr)

# Installed KBs: Get-HotFix + Windows Update history (the latter catches .NET cumulative updates).
$installedKBs = New-Object System.Collections.Generic.HashSet[string]
try { Get-HotFix -ErrorAction Stop | ForEach-Object { [void]$installedKBs.Add($_.HotFixID.ToUpper()) } } catch {}
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    if ($count -gt 0) {
        foreach ($h in $searcher.QueryHistory(0, [Math]::Min($count, 500))) {
            if (($h.ResultCode -in @(2,3)) -and ($h.Title -match '(KB\d{6,8})')) { [void]$installedKBs.Add($Matches[1].ToUpper()) }
        }
    }
} catch {}

$w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$iisInstalled = [bool]$w3svc
if ($iisInstalled) { Add-Finding 'Patch' 'IIS' 'INFO' "W3SVC present, status $($w3svc.Status)" }
else { Add-Finding 'Patch' 'IIS' 'INFO' 'W3SVC (IIS) not installed. Remote exposure via IIS is unlikely; patch state still reported.' }

# --- CVE-2026-105519 ---
$fix = $Fix105519[$build]
if (-not $fix) {
    if ([int]$build -lt 14393) {
        Add-Finding 'Patch' 'CVE-2026-105519' $(if ($iisInstalled) {'VULNERABLE'} else {'WARN'}) "Build $build (Server 2012/2012 R2 or older) has no Microsoft fix listed. Isolate, restrict access, or migrate."
    } else {
        Add-Finding 'Patch' 'CVE-2026-105519' 'WARN' "Build $build not in the fix table. Check MSRC for the Dec 10 2026 OOB update for this OS."
    }
} else {
    $need = if ($isServer -and $fix.UBRServer) { $fix.UBRServer } else { $fix.UBR }
    $kbHit = @($fix.KB | Where-Object { $installedKBs.Contains($_) })
    if ($ubr -ge $need -or $kbHit.Count -gt 0) {
        Add-Finding 'Patch' 'CVE-2026-105519' 'OK' ("Fixed: UBR {0} (needs >= {1}){2}" -f $ubr, $need, $(if ($kbHit) { "; installed $($kbHit -join ',')" } else { '' }))
    } else {
        Add-Finding 'Patch' 'CVE-2026-105519' $(if ($iisInstalled) {'VULNERABLE'} else {'WARN'}) ("Not fixed: UBR {0} < {1} and none of {2} found. Install the Dec 10 2026 OOB update and reboot." -f $ubr, $need, ($fix.KB -join ','))
    }
}

# --- CVE-2026-142748 (.NET Framework) ---
$kb142 = @($Kb142748 | Where-Object { $installedKBs.Contains($_) })
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$netVulnerable = $false
if ($ndp) {
    $rel = [int]$ndp.Release
    $fw = "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll"
    if (-not (Test-Path $fw)) { $fw = "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll" }
    $swv = Get-FileVer $fw
    if     ($rel -ge 533320) { $netLine = '4.8.1'; $min = if ($build -eq '26300') { [version]'4.8.10011.0' } else { [version]'4.8.9366.0' } }
    elseif ($rel -ge 528040) { $netLine = '4.8';   $min = [version]'4.8.4813.0' }
    elseif ($rel -ge 394802) { $netLine = '4.6.2-4.7.2'; $min = [version]'4.7.4152.0' }
    else                     { $netLine = "<4.6.2 (release $rel)"; $min = $null }

    if (-not $min) {
        $netVulnerable = $true
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 4.x)' 'VULNERABLE' ".NET $netLine is out of support and has no listed fix. Upgrade to 4.8/4.8.1 and apply the Dec 8 2026 update."
    } elseif (($swv -and $swv -ge $min) -or $kb142.Count -gt 0) {
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 4.x)' 'OK' ("Fixed: .NET {0}, System.Web.dll {1} (needs >= {2}){3}" -f $netLine, $swv, $min, $(if ($kb142) { "; installed $($kb142 -join ',')" } else { '' }))
    } else {
        $netVulnerable = $true
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 4.x)' $(if ($iisInstalled) {'VULNERABLE'} else {'WARN'}) ("Not fixed: .NET {0}, System.Web.dll {1} < {2}, no Dec 8 2026 .NET KB found. Install it and reboot." -f $netLine, $swv, $min)
    }
} else {
    Add-Finding 'Patch' 'CVE-2026-142748 (.NET 4.x)' 'INFO' '.NET Framework 4.x not detected.'
}

# .NET 3.5 (CLR 2.0) - only if present
$fw2 = "$env:windir\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll"
if (-not (Test-Path $fw2)) { $fw2 = "$env:windir\Microsoft.NET\Framework\v2.0.50727\System.Web.dll" }
$v2 = Get-FileVer $fw2
if ($v2) {
    $min2 = switch ($build) { '14393' { [version]'2.0.50727.8990' } '17763' { [version]'2.0.50727.9077' } default { if ([int]$build -ge 26100) { [version]'2.0.50727.9192' } else { $null } } }
    if (($min2 -and $v2 -ge $min2) -or $kb142.Count -gt 0) {
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 3.5)' 'OK' "System.Web.dll $v2$(if ($min2) { " (needs >= $min2)" })"
    } elseif ($min2) {
        $netVulnerable = $true
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 3.5)' $(if ($iisInstalled) {'VULNERABLE'} else {'WARN'}) "System.Web.dll $v2 < $min2. Apply the Dec 8 2026 .NET update."
    } else {
        Add-Finding 'Patch' 'CVE-2026-142748 (.NET 3.5)' 'WARN' "System.Web.dll $v2; no reference build for OS build $build and no Dec 8 KB found. Verify on MSRC."
    }
}

# Pending reboot: both fixes need a restart (IIS reset / pool recycle is not enough).
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
if ($pending) { Add-Finding 'Patch' 'Pending reboot' 'WARN' 'A reboot is pending. Updates are not active until the host restarts.' }

# ---------------------------------------------------------------------------------------------
# 2. EXPOSURE (IIS configuration)
# ---------------------------------------------------------------------------------------------
Write-Host "`n--- 2. Exposure ---" -ForegroundColor Cyan

$apps = @()
$logDirs = New-Object System.Collections.Generic.HashSet[string]
[void]$logDirs.Add((Expand-Env '%SystemDrive%\inetpub\logs\LogFiles'))
$ahcPath = "$env:windir\System32\inetsrv\config\applicationHost.config"

if (Test-Path $ahcPath) {
    try {
        [xml]$ahc = Get-Content -LiteralPath $ahcPath -Raw
        $sah = $ahc.configuration.'system.applicationHost'
        $poolDefault = $sah.applicationPools.applicationPoolDefaults.managedRuntimeVersion
        if ($null -eq $poolDefault) { $poolDefault = 'v4.0' }
        $pools = @{}
        foreach ($p in $sah.applicationPools.add) {
            $pools[$p.name] = if ($null -ne $p.managedRuntimeVersion) { $p.managedRuntimeVersion } else { $poolDefault }
        }
        $siteLogDefault = $sah.sites.siteDefaults.logFile.directory
        if ($siteLogDefault) { [void]$logDirs.Add((Expand-Env $siteLogDefault)) }
        $defaultPoolName = $sah.sites.applicationDefaults.applicationPool
        if (-not $defaultPoolName) { $defaultPoolName = 'DefaultAppPool' }

        foreach ($site in $sah.sites.site) {
            if ($site.logFile.directory) { [void]$logDirs.Add((Expand-Env $site.logFile.directory)) }
            $bind = (@($site.bindings.binding) | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join '; '
            $sitePool = if ($site.applicationDefaults.applicationPool) { $site.applicationDefaults.applicationPool } else { $defaultPoolName }
            foreach ($app in @($site.application)) {
                $root = @($app.virtualDirectory) | Where-Object { $_.path -eq '/' } | Select-Object -First 1
                $pool = if ($app.applicationPool) { $app.applicationPool } else { $sitePool }
                $apps += [pscustomobject]@{
                    Site = $site.name; Path = $app.path; Pool = $pool; Clr = $pools[$pool]
                    PhysicalPath = Expand-Env $root.physicalPath; Bindings = $bind
                }
            }
        }
    } catch { Add-Finding 'Exposure' 'applicationHost.config' 'WARN' "Could not parse: $($_.Exception.Message)" }
}

if (-not $apps) {
    Add-Finding 'Exposure' 'IIS applications' 'INFO' 'No IIS sites/applications found.'
} else {
    Add-Finding 'Exposure' 'IIS applications' 'INFO' "$($apps.Count) application(s) across $(@($apps.Site | Select-Object -Unique).Count) site(s)."
}

# Global legacy-path-handling switches (machine.config, registry).
$globalLegacy = $null
foreach ($mc in @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config", "$env:windir\Microsoft.NET\Framework\v4.0.30319\Config\machine.config")) {
    if (Test-Path $mc) {
        $t = Get-Content -LiteralPath $mc -Raw
        if ($t -match 'Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*(true|false)') { $globalLegacy = $Matches[1]; Add-Finding 'Exposure' 'machine.config' 'INFO' "UseLegacyPathHandling=$($Matches[1]) in $mc" }
    }
}
$reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext' -ErrorAction SilentlyContinue
if ($reg -and $null -ne $reg.'Switch.System.IO.UseLegacyPathHandling') {
    $globalLegacy = [string]$reg.'Switch.System.IO.UseLegacyPathHandling'
    Add-Finding 'Exposure' 'Registry AppContext' 'INFO' "Switch.System.IO.UseLegacyPathHandling = $globalLegacy"
}

$machineKeyApps = @()
foreach ($a in $apps) {
    $label = "$($a.Site)$($a.Path)"
    if ([string]::IsNullOrEmpty($a.Clr)) { Add-Finding 'Exposure' $label 'INFO' "Pool '$($a.Pool)' = No Managed Code; ASP.NET not loaded."; continue }
    $wcPath = if ($a.PhysicalPath) { Join-Path $a.PhysicalPath 'web.config' } else { $null }
    $raw = $null; $wc = $null
    if ($wcPath -and (Test-Path -LiteralPath $wcPath)) {
        $raw = Get-Content -LiteralPath $wcPath -Raw
        try { $wc = [xml]$raw } catch { Add-Finding 'Exposure' $label 'WARN' "web.config not parseable: $wcPath" }
    }

    $forms = $false; $authz = $false; $tf = $null; $legacy = $null; $pragmas = $false; $mkey = $false; $cookieless = $null
    if ($wc) {
        $forms   = [bool]$wc.SelectSingleNode("//*[local-name()='authentication'][translate(@mode,'FORMS','forms')='forms']")
        $authz   = [bool]$wc.SelectSingleNode("//*[local-name()='authorization']/*[local-name()='deny' or local-name()='allow'][@users or @roles]")
        $n = $wc.SelectSingleNode("//*[local-name()='httpRuntime']/@targetFramework"); if ($n) { $tf = $n.Value }
        $pragmas = [bool]$wc.SelectSingleNode("//*[local-name()='compilation'][translate(@urlLinePragmas,'TRUE','true')='true']")
        $mk = $wc.SelectSingleNode("//*[local-name()='machineKey'][@validationKey or @decryptionKey]")
        if ($mk -and (($mk.validationKey -and $mk.validationKey -notmatch 'AutoGenerate') -or ($mk.decryptionKey -and $mk.decryptionKey -notmatch 'AutoGenerate'))) { $mkey = $true }
        $ck = $wc.SelectSingleNode("//*[local-name()='sessionState' or local-name()='forms']/@cookieless"); if ($ck) { $cookieless = $ck.Value }
    }
    if ($raw -match 'Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*(true|false)') { $legacy = $Matches[1] }
    elseif ($raw -match 'AppContext\.SetSwitch:Switch\.System\.IO\.UseLegacyPathHandling"\s+value="(true|false)"') { $legacy = $Matches[1] }
    if (-not $legacy) { $legacy = $globalLegacy }

    # Legacy path handling is on unless httpRuntime targetFramework >= 4.6.2 (and not forced back on),
    # or the switch is explicitly false. CLR 2.0 pools cannot turn it off.
    $tfOk = $false; if ($tf) { try { $tfOk = ([version]($tf -replace '[^\d\.]','')) -ge [version]'4.6.2' } catch {} }
    $legacyOn = if ($a.Clr -eq 'v2.0') { $true } elseif ($legacy -eq 'true') { $true } elseif ($legacy -eq 'false') { $false } else { -not $tfOk }

    $notes = @("pool=$($a.Pool) clr=$($a.Clr)", "targetFramework=$(if ($tf) {$tf} else {'(none)'})", "legacyPathHandling=$(if ($legacyOn) {'ON'} else {'off'})")
    if ($cookieless) { $notes += "cookieless=$cookieless" }
    if ($pragmas)    { $notes += 'urlLinePragmas=true' }
    $detail = ($notes -join ', ') + " | $($a.Bindings)"

    if ($legacyOn -and $netVulnerable) { Add-Finding 'Exposure' "$label [142748]" 'VULNERABLE' "Unpatched .NET and legacy path handling ON. $detail" }
    elseif ($legacyOn -or $pragmas)    { Add-Finding 'Exposure' "$label [142748]" 'WARN' "Mitigation not applied (patch is the fix; this is defence in depth). $detail" }
    else                               { Add-Finding 'Exposure' "$label [142748]" 'OK' $detail }

    if ($forms -and $authz) { Add-Finding 'Exposure' "$label [105519]" 'WARN' "Forms auth + config access rules present: meets CVE-2026-105519 conditions if OS is unpatched. Review pre-patch logs for unauthenticated hits on protected pages." }
    if ($mkey) { $machineKeyApps += $label }
}
if ($machineKeyApps) { Add-Finding 'Exposure' 'Explicit machineKey' 'INFO' ("Fixed machineKey in: {0}. If any compromise is suspected, generate and deploy a new key pair." -f ($machineKeyApps -join ', ')) }

# ---------------------------------------------------------------------------------------------
# 3. COMPROMISE INDICATORS
# ---------------------------------------------------------------------------------------------
Write-Host "`n--- 3. Indicators of compromise ---" -ForegroundColor Cyan
$iocCount = 0

# Scheduled tasks (worm persistence)
foreach ($tn in $IocTasks) {
    $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    if ($t) { $iocCount++; Add-Finding 'IOC' 'Scheduled task' 'IOC' "$($t.TaskPath)$($t.TaskName) -> $(($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ')" }
}

# Running processes
foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
    $path = $null; try { $path = $p.Path } catch {}
    $name = "$($p.ProcessName).exe".ToLower()
    $bad = ($IocFileNames -contains $name) -or ($name -eq 'iisadmin.exe.exe') -or
           ($name -eq 'dllhost.exe' -and $path -and $path -notmatch '\\Windows\\(System32|SysWOW64)\\dllhost\.exe$') -or
           ($name -match '^xmrig')
    if ($bad) { $iocCount++; Add-Finding 'IOC' 'Process' 'IOC' "PID $($p.Id) $name $path" }
}

# Loader / worm files and hash matches in common drop locations
$dropDirs = @("$env:windir\Temp", "$env:ProgramData", "$env:PUBLIC", "$env:SystemDrive\inetpub", "$env:SystemDrive\Users", "$env:windir\Tasks", "$env:SystemDrive\") |
            Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
foreach ($d in $dropDirs) {
    $depth = if ($d -eq "$env:SystemDrive\") { 0 } else { 4 }
    Get-FilesLimited -Path $d -MaxDepth $depth -Extensions @('.exe','.dll') | ForEach-Object {
        $n = $_.Name.ToLower()
        $nameHit = ($IocFileNames -contains $n) -or ($n -eq 'dllhost.exe')
        if ($nameHit -or $_.LastWriteTime -ge $Since) {
            $h = Get-Sha256 $_.FullName
            if ($h -and $IocHashes.ContainsKey($h)) { $iocCount++; Add-Finding 'IOC' 'Hash match' 'IOC' "$($_.FullName) = $($IocHashes[$h])" }
            elseif ($nameHit) { $iocCount++; Add-Finding 'IOC' 'Suspicious file name' 'IOC' "$($_.FullName) ($($_.LastWriteTime))" }
        }
    }
}

# Defender exclusions and detections
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $ex = @($mp.ExclusionPath) + @($mp.ExclusionProcess) | Where-Object { $_ }
    foreach ($e in $ex) {
        $st = if ($e -match 'Temporary ASP\.NET Files|iis\.exe|iisadmin|sihosts|\\dll\.exe') { 'IOC' } elseif ($e -match 'inetpub|\\Temp\\|ProgramData|w3wp') { 'WARN' } else { 'INFO' }
        if ($st -eq 'IOC') { $iocCount++ }
        Add-Finding 'IOC' 'Defender exclusion' $st $e
    }
    $det = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Since }
    $thr = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $thr[$_.ThreatID] = $_.ThreatName }
    foreach ($x in $det) {
        $tn = $thr[$x.ThreatID]
        if ($tn -match 'IISNemes|IISLeak|IISMemLeak|Convagent|SharePointLoadShell|SuspSharePointInstance|WebShell|CoinMiner|GodPotato|PrintSpoofer') {
            $iocCount++; Add-Finding 'IOC' 'Defender detection' 'IOC' "$tn at $($x.InitialDetectionTime): $($x.Resources -join '; ')"
        }
    }
} catch { Add-Finding 'IOC' 'Defender' 'INFO' "Defender cmdlets unavailable: $($_.Exception.Message)" }

# DNS cache and live connections
try {
    Get-DnsClientCache -ErrorAction Stop | Where-Object { $e = $_.Entry; $IocDomains | Where-Object { $e -like "*$_" } } | ForEach-Object {
        $iocCount++; Add-Finding 'IOC' 'DNS cache' 'IOC' "$($_.Entry) -> $($_.Data)"
    }
} catch {}
try {
    Get-NetTCPConnection -ErrorAction Stop | Where-Object { $IocIPs -contains $_.RemoteAddress } | ForEach-Object {
        $iocCount++; Add-Finding 'IOC' 'Network connection' 'IOC' "$($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) PID $($_.OwningProcess) ($($_.State))"
    }
} catch {}
$hostsFile = Get-Content "$env:windir\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue
foreach ($dom in $IocDomains) { if ($hostsFile -match [regex]::Escape($dom)) { Add-Finding 'IOC' 'hosts file' 'WARN' "Entry for $dom (could be a sinkhole you added)" } }

# Event logs: w3wp.exe child processes, crashes
if ($isAdmin) {
    $shellRx = '\\(cmd|powershell|pwsh|certutil|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|rundll32|regsvr32|mshta|bitsadmin|curl|wget)\.exe'
    $vbc = 0
    $ms = [int64]((Get-Date) - $Since).TotalMilliseconds
    $w3 = @("$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe")
    $sources = @(
        @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Child = 'NewProcessName'; Label = '4688' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Child = 'Image'; Label = 'Sysmon' }
    )
    foreach ($src in $sources) {
        $any = $null
        try { $any = Get-WinEvent -FilterHashtable @{ LogName = $src.Log; Id = $src.Id } -MaxEvents 1 -ErrorAction Stop } catch {}
        if (-not $any) {
            if ($src.Label -eq '4688') { Add-Finding 'IOC' 'Security 4688' 'INFO' 'No process-creation (4688) events logged; enable "Audit Process Creation" with command line for future detection.' }
            continue
        }
        $parentClause = ($w3 | ForEach-Object { "Data[@Name='$($src.Parent)']='$_'" }) -join ' or '
        $xp = "*[System[EventID=$($src.Id) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[$parentClause]]"
        try {
            Get-WinEvent -LogName $src.Log -FilterXPath $xp -ErrorAction Stop | ForEach-Object {
                $xml = [xml]$_.ToXml(); $d = @{}; foreach ($f in $xml.Event.EventData.Data) { $d[$f.Name] = $f.'#text' }
                $child = $d[$src.Child]
                if ($child -match '\\vbc\.exe$') { $vbc++ }
                elseif ($child -match $shellRx) { $iocCount++; Add-Finding 'IOC' "w3wp child ($($src.Label))" 'IOC' "$($_.TimeCreated) $child $($d['CommandLine'])" }
            }
        } catch {
            if ($_.Exception.Message -notmatch 'No events were found') { Add-Finding 'IOC' "$($src.Label) query" 'INFO' $_.Exception.Message }
        }
    }
    if ($vbc -gt 0) { Add-Finding 'IOC' 'w3wp -> vbc.exe' 'WARN' "$vbc vbc.exe launches from w3wp.exe since $($Since.ToString('yyyy-MM-dd')). Normal for VB.NET pages; bursts on C#-only sites match NemesIIS exploitation." }

    try {
        $crash = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $Since } -ErrorAction Stop | Where-Object { $_.Message -match 'w3wp\.exe' })
        if ($crash.Count) { Add-Finding 'IOC' 'w3wp crashes' 'WARN' "$($crash.Count) w3wp.exe Application Error (1000) events; latest $($crash[0].TimeCreated). Failed exploit attempts can crash the worker." }
    } catch {}
    try {
        $was = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5011; StartTime = $Since } -ErrorAction Stop)
        if ($was.Count) { Add-Finding 'IOC' 'WAS 5011' 'WARN' "$($was.Count) worker-process fault events (5011); latest $($was[0].TimeCreated)." }
    } catch {}
}

# Recently changed script files in web roots (possible web shells)
$scriptExt = @('.aspx','.ashx','.asmx','.asp','.cshtml','.svc','.soap')
$recent = @()
foreach ($root in ($apps.PhysicalPath | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)) {
    $recent += @(Get-FilesLimited -Path $root -MaxDepth 25 -Extensions $scriptExt | Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since })
}
if ($recent) {
    Add-Finding 'IOC' 'Recently changed scripts' 'WARN' ("{0} script file(s) in web roots created/modified since {1}. Review against deployments: {2}" -f $recent.Count, $Since.ToString('yyyy-MM-dd'), (($recent | Sort-Object LastWriteTime -Descending | Select-Object -First 15 | ForEach-Object { "$($_.FullName) [$($_.LastWriteTime)]" }) -join '; '))
}

# IIS logs
if (-not $SkipLogs) {
    $logFiles = foreach ($ld in $logDirs) { if (Test-Path -LiteralPath $ld) { Get-ChildItem -LiteralPath $ld -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } } }
    $logFiles = @($logFiles | Sort-Object FullName -Unique)
    Write-Host "Scanning $($logFiles.Count) IIS log file(s)..." -ForegroundColor Gray
    $hits = 0; $samples = New-Object System.Collections.Generic.List[string]; $srcIPs = @{}
    foreach ($lf in $logFiles) {
        if ($lf.Length -gt $MaxLogMB * 1MB) { Add-Finding 'IOC' 'IIS log skipped' 'INFO' "$($lf.FullName) larger than $MaxLogMB MB"; continue }
        $ipIdx = -1
        $reader = $null
        try {
            # IIS holds the active log open for writing; FileShare.ReadWrite lets us read it anyway.
            $fs = New-Object System.IO.FileStream($lf.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
            $reader = New-Object System.IO.StreamReader($fs)
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $ipIdx = [array]::IndexOf(($line.Substring(9).Trim() -split ' '), 'c-ip'); continue }
                if ($line.StartsWith('#')) { continue }
                if ($LogRegex.IsMatch($line)) {
                    $hits++
                    if ($samples.Count -lt 25) { $samples.Add("$($lf.Name): $line") }
                    if ($ipIdx -ge 0) { $ip = ($line -split ' ')[$ipIdx]; $srcIPs[$ip] = 1 + [int]$srcIPs[$ip] }
                }
            }
        } catch { Add-Finding 'IOC' 'IIS log unreadable' 'INFO' "$($lf.FullName): $($_.Exception.Message)" }
        finally { if ($reader) { $reader.Dispose() } }
    }
    if ($hits -gt 0) {
        $iocCount++
        $top = ($srcIPs.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Key)($($_.Value))" }) -join ', '
        Add-Finding 'IOC' 'IIS log patterns' 'IOC' "$hits request(s) match NemesIIS/105519 patterns. Top sources: $top. A 4xx/5xx status does not rule out success."
        $samples | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkMagenta }
    } elseif ($logFiles.Count) {
        Add-Finding 'IOC' 'IIS log patterns' 'OK' "No matching requests in $($logFiles.Count) file(s)."
    } else {
        Add-Finding 'IOC' 'IIS log patterns' 'INFO' 'No IIS logs found in the lookback window (logging off, or logs moved/shipped elsewhere).'
    }
} else { $samples = @() }

# ---------------------------------------------------------------------------------------------
# Summary / report
# ---------------------------------------------------------------------------------------------
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$base = Join-Path $OutDir "iis-dec2026-$env:COMPUTERNAME-$stamp"
try {
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $Findings | Export-Csv -NoTypeInformation -Path "$base.csv" -Encoding UTF8 -WarningAction SilentlyContinue
    [pscustomobject]@{
        host = $env:COMPUTERNAME; generated = (Get-Date).ToString('o'); lookbackDays = $Days
        os = "$($cv.ProductName) $build.$ubr"; findings = $Findings; logSamples = $samples
    } | ConvertTo-Json -Depth 5 | Set-Content -Path "$base.json" -Encoding UTF8
} catch { Write-Warning "Could not write report: $($_.Exception.Message)" }

$vulnCount = @($Findings | Where-Object Status -eq 'VULNERABLE').Count
$iocTotal  = @($Findings | Where-Object Status -eq 'IOC').Count
$warnCount = @($Findings | Where-Object Status -eq 'WARN').Count

Write-Host "`n=== Summary for $env:COMPUTERNAME ===" -ForegroundColor Cyan
Write-Host ("Vulnerable/exposed: {0}   Possible IOCs: {1}   Warnings: {2}" -f $vulnCount, $iocTotal, $warnCount)
if ($iocTotal -gt 0) {
    Write-Host "POSSIBLE COMPROMISE. Patching will not remove an attacker. Preserve logs and memory, isolate the host, rotate ASP.NET machine keys and credentials, and start incident response." -ForegroundColor Magenta
} elseif ($vulnCount -gt 0) {
    Write-Host "VULNERABLE. Install the Dec 8 2026 .NET update and the Dec 10 2026 OOB Windows update, then reboot. Restrict access to internet-facing sites until done." -ForegroundColor Red
} else {
    Write-Host "No vulnerable state or indicators found by these checks." -ForegroundColor Green
}
Write-Host "Report: $base.json / .csv`n"

if ($iocTotal -gt 0) { exit 2 } elseif ($vulnCount -gt 0) { exit 1 } else { exit 0 }
