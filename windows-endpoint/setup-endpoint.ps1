<#
.SYNOPSIS
  Turns a fresh Windows 11 VM into a monitored SOC lab endpoint (docs/windows-vm.md).

.DESCRIPTION
  Run once in an Administrator PowerShell (inputs.conf is used from the same folder, else fetched from -FilesUrl):
    powershell -ExecutionPolicy Bypass -File .\setup-endpoint.ps1 -AcceptSplunkLicense

  1. Audit policy: process creation with command line (4688), account and group changes (4720, 4728, 4732).
  2. PowerShell module (4103) and script block (4104) logging.
  3. Built-in Sysmon with the sysmon-modular "balanced" config (pinned release, SHA-256 checked).
  4. Splunk Universal Forwarder 10.6.2.5 (SHA-512 checked), sending to the lab's Splunk on 192.168.122.1:9997.
     It runs as the least-privileged "NT SERVICE\SplunkForwarder" account, added to Event Log Readers
     (read-only) instead of being given SeSecurityPrivilege (which could also delete logs).
  5. Renames the computer (default WIN11-SOC) so its events are easy to tell apart from the OTRF datasets.

  Safe to run again: finished steps are skipped.

.PARAMETER AcceptSplunkLicense
  Required. By passing it you accept the Splunk General Terms for the Universal Forwarder
  (https://www.splunk.com/en_us/legal/splunk-general-terms.html). The installer runs with AGREETOLICENSE=yes.
#>
[CmdletBinding()]
param(
    [switch]$AcceptSplunkLicense,
    [string]$Indexer      = '192.168.122.1:9997',
    [string]$FilesUrl     = 'http://192.168.122.1:8081',   # where to fetch inputs.conf if it isn't next to the script
    [string]$ComputerName = 'WIN11-SOC'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar on
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Work = 'C:\ProgramData\soclab'
$SysmonConfigUrl    = 'https://github.com/olafhartong/sysmon-modular/releases/download/configs-a45dedb13a43/sysmonconfig.xml'
$SysmonConfigSha256 = '64bec37ba849c5f2934a55d2a29e7ddfae46a30d56f7f2908d1f8a454898797e'
$UfMsiName   = 'splunkforwarder-10.6.2.5-b07ce3b48d58-windows-x64.msi'
$UfMsiUrl    = "https://download.splunk.com/products/universalforwarder/releases/10.6.2.5/windows/$UfMsiName"
$UfMsiSha512 = 'c2642f25f444b9fc9164d7391718ed8a0eabd7f9fbfb6c47e75f203e7fb3262cdb519c94f6c5643b7c574d34723ff4d54a91f55d553603a0da37d9737ef30242'
$UfHome      = 'C:\Program Files\SplunkUniversalForwarder'
$UfService   = 'SplunkForwarder'
$UfAccount   = 'NT SERVICE\SplunkForwarder'
$EventLogReadersSid = 'S-1-5-32-573'   # "Event Log Readers", by SID so it works in any Windows language

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Ok($text)   { Write-Host "    OK: $text" -ForegroundColor Green }
function Get-Verified($url, $path, $algorithm, $expected) {
    if (-not (Test-Path $path) -or (Get-FileHash $path -Algorithm $algorithm).Hash -ne $expected.ToUpper()) {
        Write-Host "    downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing
    }
    $actual = (Get-FileHash $path -Algorithm $algorithm).Hash
    if ($actual -ne $expected.ToUpper()) {
        Remove-Item $path -Force
        throw "$algorithm checksum mismatch for $path (got $actual). File deleted; nothing was installed."
    }
    Ok "$(Split-Path $path -Leaf) $algorithm checksum matches"
}

# ---- preflight ---------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an Administrator PowerShell (right-click > Run as administrator).' }
if (-not $AcceptSplunkLicense) {
    throw 'Add -AcceptSplunkLicense to confirm you accept the Splunk General Terms for the Universal Forwarder.'
}
New-Item -ItemType Directory -Path $Work -Force | Out-Null
$inputsConf = Join-Path $PSScriptRoot 'inputs.conf'
if (-not (Test-Path $inputsConf)) {
    $inputsConf = Join-Path $Work 'inputs.conf'
    Invoke-WebRequest -Uri "$FilesUrl/inputs.conf" -OutFile $inputsConf -UseBasicParsing
}

Step "Checking that Splunk at $Indexer is reachable"
$idxHost, $idxPort = $Indexer.Split(':')
if (-not (Test-NetConnection -ComputerName $idxHost -Port ([int]$idxPort) -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    throw "Cannot reach $Indexer. On the host: is the lab up (make up) with COMPOSE_FILE including compose.windows-vm.yml?"
}
Ok "$Indexer accepts connections"

# ---- 1. audit policy ---------------------------------------------------------------------------
Step 'Audit policy: process creation with command line, account and group changes'
foreach ($sub in 'Process Creation', 'User Account Management', 'Security Group Management') {
    auditpol /set /subcategory:"$sub" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for '$sub'" }
}
$audit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
Ok 'events 4688 (with command line), 4720/4722/4724, 4728/4732 enabled'

# ---- 2. PowerShell logging ---------------------------------------------------------------------
Step 'PowerShell module logging (4103) and script block logging (4104)'
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$ps\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$ps\ModuleLogging" -Name EnableModuleLogging -Value 1 -Type DWord
Set-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type String
Ok 'enabled for all modules (new PowerShell windows pick it up)'

# ---- 3. Sysmon ---------------------------------------------------------------------------------
Step 'Sysmon (built into Windows 11) with the sysmon-modular balanced config'
$sysmonCfg = Join-Path $Work 'sysmonconfig.xml'
Get-Verified $SysmonConfigUrl $sysmonCfg 'SHA256' $SysmonConfigSha256
$feature = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
if (-not $feature) {
    throw 'This Windows build has no built-in Sysmon feature. Run Windows Update, or install Sysinternals Sysmon instead.'
}
if ($feature.State -ne 'Enabled') {
    $r = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All -NoRestart
    if ($r.RestartNeeded) {
        Write-Warning 'Windows must restart to finish enabling Sysmon. Restart, then run this script again.'
        return
    }
}
$sysmonExe = (Get-Command sysmon.exe -ErrorAction SilentlyContinue).Source
if (-not $sysmonExe) { throw 'Sysmon feature is enabled but sysmon.exe was not found. Restart and run again.' }
if (Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') {
    & $sysmonExe -c $sysmonCfg     # already installed: just (re)load the config
} else {
    & $sysmonExe -i $sysmonCfg     # Microsoft's documented syntax for built-in Sysmon
    if ($LASTEXITCODE -ne 0) { & $sysmonExe -accepteula -i $sysmonCfg }   # standalone Sysinternals syntax
}
if ($LASTEXITCODE -ne 0) { throw "sysmon returned exit code $LASTEXITCODE" }
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 | Out-Null
Ok 'Sysmon is running and writing to Microsoft-Windows-Sysmon/Operational'

# ---- 4. Splunk Universal Forwarder -------------------------------------------------------------
Step 'Splunk Universal Forwarder'
if (-not (Get-Service -Name $UfService -ErrorAction SilentlyContinue)) {
    $msi = Join-Path $Work $UfMsiName
    Get-Verified $UfMsiUrl $msi 'SHA512' $UfMsiSha512
    $log = Join-Path $Work 'uf-install.log'
    $msiArgs = "/i `"$msi`" AGREETOLICENSE=yes RECEIVING_INDEXER=`"$Indexer`" LAUNCHSPLUNK=0 /quiet /L*v `"$log`""
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Forwarder install failed (msiexec exit $($p.ExitCode)). See $log" }
    # The installer writes the forwarder's random admin password to %TEMP%\splunk.log; Splunk says to delete it.
    Remove-Item "$env:TEMP\splunk.log" -Force -ErrorAction SilentlyContinue
    Ok 'installed'
} else { Ok 'already installed' }

$readers = (Get-LocalGroup -SID $EventLogReadersSid).Name
$members = & net.exe localgroup "$readers" | Out-String
if ($members -notmatch [regex]::Escape($UfAccount)) {
    # Add-LocalGroupMember can't always resolve virtual service accounts; net.exe can.
    & net.exe localgroup "$readers" "$UfAccount" /add | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not add $UfAccount to $readers" }
}
Ok "$UfAccount is in Event Log Readers (read-only access to Security and Sysmon logs)"

$app = Join-Path $UfHome 'etc\apps\soclab_win\local'
New-Item -ItemType Directory -Path $app -Force | Out-Null
Copy-Item $inputsConf (Join-Path $app 'inputs.conf') -Force
Ok 'inputs.conf installed as app soclab_win'

Restart-Service $UfService -ErrorAction SilentlyContinue
if ((Get-Service $UfService).Status -ne 'Running') { Start-Service $UfService }
Ok "service $UfService is running"

# ---- 5. computer name --------------------------------------------------------------------------
if ($env:COMPUTERNAME -ne $ComputerName) {
    Step "Renaming this computer to $ComputerName"
    Rename-Computer -NewName $ComputerName -Force
    Write-Warning "Restart Windows to finish the rename. Until then events arrive as host $env:COMPUTERNAME."
}

Write-Host "`nDone. Within a minute, search in Splunk:  index=windows sourcetype=XmlWinEventLog | stats count by host source" -ForegroundColor Green
