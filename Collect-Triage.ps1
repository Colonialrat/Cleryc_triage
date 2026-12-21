<#
.SYNOPSIS
    Cleryc Triage by Cleryc Labs - Portable USB Triage Collector (Windows 10/11)
.DESCRIPTION
    Strictly READ-ONLY diagnostic collection. Never changes customer settings,
    registry keys, services, or files on the customer PC. The only file written
    is the report inside the toolkit's reports\ folder (on the USB drive).
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
.PARAMETER Redact
    Mask usernames, email addresses, IPv4 addresses, MAC addresses and serial numbers.
.PARAMETER OutputDir
    Optional alternate folder for the report (default: <script folder>\reports).
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-Triage.ps1
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-Triage.ps1 -Redact
#>
[CmdletBinding()]
param(
    [switch]$Redact,
    [string]$OutputDir
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$swTotal = [System.Diagnostics.Stopwatch]::StartNew()

# ------------------------------------------------------------------ helpers --
$script:Body  = New-Object System.Text.StringBuilder
$script:Flags = New-Object System.Collections.Generic.List[string]
$script:Notes = New-Object System.Collections.Generic.List[string]
$script:Serials = New-Object System.Collections.Generic.List[string]

function Add-L { param([string]$Text = '') [void]$script:Body.AppendLine($Text) }
function Add-Section { param([string]$Title) Add-L ''; Add-L ('=' * 78); Add-L ("  $Title"); Add-L ('=' * 78) }
function Add-Flag { param([string]$Level, [string]$Text) $script:Flags.Add(("[{0}] {1}" -f $Level, $Text)) }
function Add-Note { param([string]$Text) $script:Notes.Add($Text) }
function Track-Serial { param($Value) if ($Value) { $v = Clean-Serial $Value; if ($v.Length -ge 4) { $script:Serials.Add($v) } } }

# Removes non-printable / control characters (e.g. trailing 0x06 0x18 bytes some USB
# bridges append) and collapses whitespace so serial strings print cleanly.
function Clean-Serial {
    param($Value)
    if ($null -eq $Value) { return '' }
    $s = ([string]$Value) -replace '[\x00-\x1F\x7F-\x9F]', ''
    $s = $s -replace '\s{2,}', ' '
    return $s.Trim()
}

function Fmt-mV {
    param($V)
    if ($null -eq $V -or ([string]$V).Trim() -eq '') { return 'n/a' }
    try {
        $n = [int]$V
        if ($n -le 0) { return 'n/a' }
        if ($n -ge 100) { return ('{0:0.00} V' -f ($n / 1000)) }
        return ('{0} mV' -f $n)
    } catch { return [string]$V }
}

function Short {
    param($Text, [int]$Max = 220)
    if ($null -eq $Text) { return '' }
    $t = ([string]$Text) -replace '[\r\n\t]+', ' '
    $t = $t -replace '\s{2,}', ' '
    $t = $t.Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max - 3) + '...' }
    return $t
}

function Fmt-GB { param($Bytes) if ($null -eq $Bytes -or $Bytes -eq '') { return 'n/a' }; return ('{0:N1} GB' -f ([double]$Bytes / 1GB)) }
function Fmt-Date { param($D) if ($null -eq $D -or $D -eq '') { return 'n/a' }; try { return ([datetime]$D).ToString('yyyy-MM-dd HH:mm:ss') } catch { return [string]$D } }
function Val { param($V, [string]$Default = 'n/a') if ($null -eq $V -or ([string]$V).Trim() -eq '') { return $Default }; return ([string]$V).Trim() }

# Runs a scriptblock in a background runspace with a hard timeout so a hung
# provider (WMI, Defender, event log) can never stall the collection.
function Invoke-Safe {
    param([scriptblock]$Script, [int]$TimeoutSec = 15, [string]$Label = 'operation')
    $ps = $null
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript($Script.ToString())
        $handle = $ps.BeginInvoke()
        if (-not $handle.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) {
            try { $ps.Stop() } catch { }
            Add-Note "$Label timed out after $TimeoutSec s (skipped)."
            return [pscustomobject]@{ Ok = $false; Output = @(); Error = "timeout after $TimeoutSec s" }
        }
        $out = @($ps.EndInvoke($handle))
        $err = ''
        if ($ps.Streams.Error.Count -gt 0) { $err = ($ps.Streams.Error | ForEach-Object { $_.ToString() }) -join '; ' }
        return [pscustomobject]@{ Ok = $true; Output = $out; Error = $err }
    } catch {
        return [pscustomobject]@{ Ok = $false; Output = @(); Error = $_.Exception.Message }
    } finally {
        if ($ps) { try { $ps.Dispose() } catch { } }
    }
}

function Get-RegValueSafe {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}
function Test-RegKey { param([string]$Path) try { return (Test-Path -LiteralPath $Path -ErrorAction Stop) } catch { return $false } }

# ------------------------------------------------------------- environment --
$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
$privLabel = 'Standard User'
if ($isAdmin) { $privLabel = 'Administrator' }
$psVer = $PSVersionTable.PSVersion.ToString()

$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $OutputDir) { $OutputDir = Join-Path $scriptDir 'reports' }
$reportPath = $null

Write-Host ''
Write-Host '  Cleryc Triage by Cleryc Labs - Portable USB Triage Collector' -ForegroundColor Cyan
Write-Host ("  Privilege: {0}   PowerShell: {1}   Redact: {2}" -f $privLabel, $psVer, [bool]$Redact)
if (-not $isAdmin) {
    Write-Host '  NOTE: Standard User mode - SMART/reliability counters, TPM, some logs may be limited.' -ForegroundColor Yellow
    Write-Host '        Re-run Run-Triage.bat and choose [Y] to elevate for full data.' -ForegroundColor Yellow
}
Write-Host '  Collecting (read-only)...' -ForegroundColor Gray

if (-not $isAdmin) {
    Add-Note 'Ran as Standard User: storage reliability/SMART counters, TPM details and some System log entries may be missing or incomplete. Re-run elevated for full data.'
}

# ------------------------------------------------------------- system info --
Write-Host '   - System / OS / BIOS / hardware'
$os   = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cs   = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
$bb   = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
$cpu  = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue)
$csp  = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue

Track-Serial $bios.SerialNumber
Track-Serial $bb.SerialNumber
Track-Serial $csp.IdentifyingNumber

$sysLines = New-Object System.Collections.Generic.List[string]
$lastBoot = $null; $uptimeStr = 'n/a'
if ($os) {
    $lastBoot = $os.LastBootUpTime
    if ($lastBoot) {
        $up = (Get-Date) - $lastBoot
        $uptimeStr = '{0}d {1}h {2}m' -f $up.Days, $up.Hours, $up.Minutes
    }
}
$dispVer = Val (Get-RegValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'DisplayVersion') ''
if (-not $dispVer) { $dispVer = Val (Get-RegValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'ReleaseId') '' }
$ubr = Get-RegValueSafe 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
$buildFull = if ($os) { [string]$os.BuildNumber } else { 'n/a' }
if ($null -ne $ubr) { $buildFull = "$buildFull.$ubr" }

$sysLines.Add(("Computer Name     : {0}" -f (Val $env:COMPUTERNAME)))
$sysLines.Add(("Logged-on User    : {0}" -f (Val $cs.UserName (Val $env:USERNAME))))
$sysLines.Add(("OS                : {0} {1} ({2})" -f (Val $os.Caption), $dispVer, (Val $os.OSArchitecture)))
$sysLines.Add(("OS Version/Build  : {0} / {1}" -f (Val $os.Version), $buildFull))
$sysLines.Add(("Install Date      : {0}" -f (Fmt-Date $os.InstallDate)))
$sysLines.Add(("Last Boot         : {0}" -f (Fmt-Date $lastBoot)))
$sysLines.Add(("Uptime            : {0}" -f $uptimeStr))
$tzId = 'n/a'; try { $tzId = (Get-TimeZone -ErrorAction Stop).Id } catch { }
$sysLines.Add(("Local Time        : {0} ({1})" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $tzId))
$sysLines.Add(("Manufacturer      : {0}" -f (Val $cs.Manufacturer)))
$sysLines.Add(("Model             : {0}" -f (Val $cs.Model)))
$sysLines.Add(("System SKU        : {0}" -f (Val $cs.SystemSKUNumber)))
$sysLines.Add(("Serial Number     : {0}" -f (Val (Clean-Serial $bios.SerialNumber))))
$sysLines.Add(("Baseboard         : {0} {1}" -f (Val $bb.Manufacturer), (Val $bb.Product)))
$sysLines.Add(("BIOS              : {0} {1}  (date {2})" -f (Val $bios.Manufacturer), (Val $bios.SMBIOSBIOSVersion), (Fmt-Date $bios.ReleaseDate)))
$fwType = 'n/a'
$fw = Get-RegValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
if ($fw -eq 1) { $fwType = 'Legacy BIOS' } elseif ($fw -eq 2) { $fwType = 'UEFI' }
$sysLines.Add(("Firmware Type     : {0}" -f $fwType))

$sb = 'n/a (legacy BIOS or unsupported)'
try {
    $sbVal = Confirm-SecureBootUEFI -ErrorAction Stop
    if ($sbVal) { $sb = 'Enabled' } else { $sb = 'Disabled' }
} catch {
    $regSb = Get-RegValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
    if ($regSb -eq 1) { $sb = 'Enabled' } elseif ($regSb -eq 0) { $sb = 'Disabled' } elseif (-not $isAdmin) { $sb = 'Unknown (may require Administrator)' }
}
$sysLines.Add(("Secure Boot       : {0}" -f $sb))

$tpmStr = 'Not detected / not accessible'
$tpmRes = Invoke-Safe -TimeoutSec 8 -Label 'TPM query' -Script {
    Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop |
        Select-Object IsEnabled_InitialValue, IsActivated_InitialValue, SpecVersion, ManufacturerIdTxt
}
if ($tpmRes.Ok -and $tpmRes.Output.Count -gt 0 -and $tpmRes.Output[0]) {
    $t = $tpmRes.Output[0]
    $tpmStr = 'Present; Enabled={0}; Activated={1}; Spec={2}; Mfr={3}' -f $t.IsEnabled_InitialValue, $t.IsActivated_InitialValue, (Val $t.SpecVersion), (Val $t.ManufacturerIdTxt)
} elseif (-not $isAdmin) {
    $tpmStr = 'Unknown (TPM details require Administrator, or no TPM present)'
}
$sysLines.Add(("TPM               : {0}" -f $tpmStr))

foreach ($c in $cpu) {
    $sysLines.Add(("CPU               : {0}" -f (Val $c.Name)))
    $sysLines.Add(("  Cores/Logical   : {0} cores / {1} logical; Max Clock {2} MHz; Current Load {3}%" -f $c.NumberOfCores, $c.NumberOfLogicalProcessors, $c.MaxClockSpeed, (Val $c.LoadPercentage)))
}
$totalRamGB = $null
if ($cs) { $totalRamGB = [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 1) }
$freeRamGB = $null
if ($os) { $freeRamGB = [math]::Round([double]$os.FreePhysicalMemory / 1MB, 1) }
$sysLines.Add(("RAM Total         : {0} GB (free {1} GB)" -f (Val $totalRamGB), (Val $freeRamGB)))
$dimms = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
$slots = Get-CimInstance Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue | Select-Object -First 1
if ($slots) { $sysLines.Add(("RAM Slots         : {0} used of {1}" -f $dimms.Count, $slots.MemoryDevices)) }
$dimmIdx = 1
$script:RamAboveRated = $false
$memTypeMap = @{ 20 = 'DDR'; 21 = 'DDR2'; 22 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'; 34 = 'DDR5'; 35 = 'LPDDR5' }
foreach ($d in $dimms) {
    Track-Serial $d.SerialNumber
    $mt = 0; try { $mt = [int]$d.SMBIOSMemoryType } catch { }
    $mtName = 'type ' + $mt
    if ($memTypeMap.ContainsKey($mt)) { $mtName = $memTypeMap[$mt] }
    $loc = Val $d.DeviceLocator
    $bank = Val $d.BankLabel
    $rated = Val $d.Speed
    $conf = Val $d.ConfiguredClockSpeed
    $sysLines.Add(("  DIMM #{0}  Locator={1}  Bank={2}  {3}  {4}  rated {5} MT/s  configured {6} MT/s  voltage {7}  {8} {9}  SN {10}" -f ($dimmIdx), $loc, $bank, (Fmt-GB $d.Capacity), $mtName, $rated, $conf, (Fmt-mV $d.ConfiguredVoltage), (Val $d.Manufacturer), (Val $d.PartNumber), (Val (Clean-Serial $d.SerialNumber))))
    try {
        if ($d.Speed -and $d.ConfiguredClockSpeed -and ([int]$d.ConfiguredClockSpeed -gt [int]$d.Speed)) {
            $script:RamAboveRated = $true
        }
    } catch { }
    $dimmIdx++
}

$gpus = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)
foreach ($g in $gpus) {
    $vram = $null
    try {
        $cls = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
        Get-ChildItem -LiteralPath $cls -ErrorAction Stop | ForEach-Object {
            $desc = Get-RegValueSafe $_.PSPath 'DriverDesc'
            if (-not $vram -and $desc -eq $g.Name) { $vram = Get-RegValueSafe $_.PSPath 'HardwareInformation.qwMemorySize' }
        }
    } catch { }
    if (-not $vram) { $vram = $g.AdapterRAM }
    $sysLines.Add(("GPU               : {0}" -f (Val $g.Name)))
    $sysLines.Add(("  Driver          : {0}  (date {1}); VRAM {2}; Status {3}; Res {4}x{5}" -f (Val $g.DriverVersion), (Fmt-Date $g.DriverDate), (Fmt-GB $vram), (Val $g.Status), (Val $g.CurrentHorizontalResolution), (Val $g.CurrentVerticalResolution)))
}

# ------------------------------------------------------- disks & health -----
Write-Host '   - Disks / drive health'
$diskLines = New-Object System.Collections.Generic.List[string]
$vols = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)
$diskLines.Add('Logical Volumes:')
$diskLines.Add(('  {0,-6} {1,-18} {2,-6} {3,10} {4,10} {5,8}' -f 'Drive', 'Label', 'FS', 'Size', 'Free', '%Free'))
foreach ($v in $vols) {
    $pct = $null
    if ($v.Size -gt 0) { $pct = [math]::Round(100 * [double]$v.FreeSpace / [double]$v.Size, 1) }
    $diskLines.Add(('  {0,-6} {1,-18} {2,-6} {3,10} {4,10} {5,7}%' -f $v.DeviceID, (Short $v.VolumeName 18), (Val $v.FileSystem), (Fmt-GB $v.Size), (Fmt-GB $v.FreeSpace), (Val $pct)))
    if ($null -ne $pct -and $pct -lt 10) {
        Add-Flag 'WARN' ("Low disk space on {0} - only {1}% free ({2} free of {3})" -f $v.DeviceID, $pct, (Fmt-GB $v.FreeSpace), (Fmt-GB $v.Size))
    }
}
if ($vols.Count -eq 0) { $diskLines.Add('  (no fixed logical volumes found)') }

$diskLines.Add('')
$diskLines.Add('Physical Disks (Win32_DiskDrive):')
$dd = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)
foreach ($d in $dd) {
    Track-Serial $d.SerialNumber
    $diskLines.Add(('  {0}  {1}  {2}  {3}  Interface={4}  Status={5}  Serial={6}' -f $d.DeviceID, (Val $d.Model), (Fmt-GB $d.Size), (Val $d.MediaType), (Val $d.InterfaceType), (Val $d.Status), (Val (Clean-Serial $d.SerialNumber))))
    if ($d.Status -and $d.Status -notin @('OK', 'Unknown')) { Add-Flag 'WARN' ("Disk '{0}' reports Status = {1}" -f $d.Model, $d.Status) }
}

$diskLines.Add('')
$diskLines.Add('Physical Disks (Get-PhysicalDisk):')
$pdRes = Invoke-Safe -TimeoutSec 15 -Label 'Get-PhysicalDisk' -Script {
    Get-PhysicalDisk -ErrorAction Stop | Select-Object DeviceId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus, Size, SerialNumber, FirmwareVersion
}
if ($pdRes.Ok -and $pdRes.Output.Count -gt 0) {
    foreach ($p in @($pdRes.Output)) {
        if (-not $p) { continue }
        Track-Serial $p.SerialNumber
        $ops = (@($p.OperationalStatus) | ForEach-Object { [string]$_ }) -join ','
        $diskLines.Add(('  #{0}  {1}  {2}/{3}  Health={4}  OpStatus={5}  {6}  FW={7}  Serial={8}' -f $p.DeviceId, (Val $p.FriendlyName), (Val $p.MediaType), (Val $p.BusType), (Val $p.HealthStatus), $ops, (Fmt-GB $p.Size), (Val $p.FirmwareVersion), (Val (Clean-Serial $p.SerialNumber))))
        if ($p.HealthStatus -and ([string]$p.HealthStatus) -ne 'Healthy' -and ([string]$p.HealthStatus) -ne '0') {
            Add-Flag 'CRIT' ("Physical disk #{0} '{1}' reports HealthStatus = {2}" -f $p.DeviceId, $p.FriendlyName, $p.HealthStatus)
        }
        if ($ops -and $ops -notmatch '^(OK|Online|OK,Online|Online,OK)$') {
            Add-Flag 'WARN' ("Physical disk #{0} '{1}' OperationalStatus = {2}" -f $p.DeviceId, $p.FriendlyName, $ops)
        }
    }
} else {
    $diskLines.Add(('  Unavailable: {0}' -f (Short $pdRes.Error 200)))
}

$diskLines.Add('')
$diskLines.Add('Storage Reliability Counters (Get-StorageReliabilityCounter):')
$rcRes = Invoke-Safe -TimeoutSec 20 -Label 'Get-StorageReliabilityCounter' -Script {
    Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
        $pd = $_
        $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Id = $pd.DeviceId; Name = $pd.FriendlyName
            Temp = $rc.Temperature; TempMax = $rc.TemperatureMax; Wear = $rc.Wear
            ReadErrTotal = $rc.ReadErrorsTotal; ReadErrUncorr = $rc.ReadErrorsUncorrected
            WriteErrTotal = $rc.WriteErrorsTotal; WriteErrUncorr = $rc.WriteErrorsUncorrected
            PowerOnHours = $rc.PowerOnHours
            HasData = [bool]$rc
        }
    }
}
$rcAny = $false
if ($rcRes.Ok) {
    foreach ($r in @($rcRes.Output)) {
        if (-not $r -or -not $r.HasData) { continue }
        $rcAny = $true
        $diskLines.Add(('  #{0} {1}: Temp={2}C (max {3})  Wear={4}%  ReadErr={5} (uncorr {6})  WriteErr={7} (uncorr {8})  PowerOnHours={9}' -f $r.Id, (Val $r.Name), (Val $r.Temp), (Val $r.TempMax), (Val $r.Wear), (Val $r.ReadErrTotal), (Val $r.ReadErrUncorr), (Val $r.WriteErrTotal), (Val $r.WriteErrUncorr), (Val $r.PowerOnHours)))
        try {
            if ([double]$r.ReadErrUncorr -gt 0 -or [double]$r.WriteErrUncorr -gt 0) {
                Add-Flag 'CRIT' ("Disk #{0} '{1}' has uncorrected errors (read {2}, write {3})" -f $r.Id, $r.Name, $r.ReadErrUncorr, $r.WriteErrUncorr)
            }
            if ($null -ne $r.Wear -and [double]$r.Wear -ge 90) { Add-Flag 'WARN' ("Disk #{0} '{1}' wear indicator {2}% (SSD near end of rated life)" -f $r.Id, $r.Name, $r.Wear) }
            if ($null -ne $r.Temp -and [double]$r.Temp -ge 70) { Add-Flag 'WARN' ("Disk #{0} '{1}' temperature {2}C" -f $r.Id, $r.Name, $r.Temp) }
        } catch { }
    }
}
if (-not $rcAny) {
    if (-not $isAdmin) {
        $diskLines.Add('  Not available in Standard User mode (reliability counters require Administrator). See SMART fallback below.')
    } else {
        $diskLines.Add(('  Not available (unsupported controller/driver or no data returned). {0}' -f (Short $rcRes.Error 160)))
    }
}

$diskLines.Add('')
$diskLines.Add('SMART Predict Status (WMI root\wmi MSStorageDriver_FailurePredictStatus):')
$fpRes = Invoke-Safe -TimeoutSec 10 -Label 'SMART FailurePredictStatus' -Script {
    Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop |
        Select-Object InstanceName, PredictFailure, Reason
}
if ($fpRes.Ok -and $fpRes.Output.Count -gt 0) {
    foreach ($f in @($fpRes.Output)) {
        if (-not $f) { continue }
        $pred = 'OK (no failure predicted)'
        if ($f.PredictFailure) { $pred = 'FAILURE PREDICTED' }
        $diskLines.Add(('  {0}  -> {1}  Reason={2}' -f (Val $f.InstanceName), $pred, (Val $f.Reason '0')))
        if ($f.PredictFailure) { Add-Flag 'CRIT' ("SMART predicts FAILURE on {0} (Reason {1})" -f $f.InstanceName, $f.Reason) }
    }
} else {
    $why = 'no data'
    if (-not $isAdmin) { $why = 'requires Administrator' }
    elseif (-not $fpRes.Ok) { $why = $fpRes.Error }
    elseif ($fpRes.Error) { $why = $fpRes.Error }
    $diskLines.Add(('  Unavailable ({0}). NVMe/USB/RAID drives often do not expose this class.' -f (Short $why 160)))
}

# ----------------------------------------------------- BSOD / crash data ----
Write-Host '   - BSOD / BugCheck / minidumps'
$bsodLines = New-Object System.Collections.Generic.List[string]
$since30 = (Get-Date).AddDays(-30)

# Reads named EventData fields from an event's XML (returns a hashtable).
function Get-EventData {
    param($Xml)
    $h = @{}
    if (-not $Xml) { return $h }
    try {
        [xml]$x = [string]$Xml
        if ($x.Event -and $x.Event.EventData -and $x.Event.EventData.Data) {
            foreach ($d in @($x.Event.EventData.Data)) {
                if ($d -is [System.Xml.XmlElement] -and $d.HasAttribute('Name')) { $h[$d.GetAttribute('Name')] = [string]$d.InnerText }
            }
        }
    } catch { }
    return $h
}

function Get-EventsSafe {
    param([string]$LogName, [string]$Extra, [int]$Max = 200, [int]$TimeoutSec = 12, [string]$Label = 'event query')
    $cmd = "Get-WinEvent -FilterHashtable @{ LogName='$LogName'; $Extra } -MaxEvents $Max -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message, @{n='Xml';e={$_.ToXml()}}"
    return (Invoke-Safe -TimeoutSec $TimeoutSec -Label $Label -Script ([scriptblock]::Create($cmd)))
}

$crashDefs = @(
    @{ Name = 'BugCheck (System 1001, WER-SystemErrorReporting)'; Extra = "Id=1001; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'Kernel-Power 41 (unexpected power loss / hard hang)'; Extra = "Id=41; ProviderName='Microsoft-Windows-Kernel-Power'; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'Unexpected Shutdown (6008)'; Extra = "Id=6008; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'WHEA-Logger hardware errors (17/18/19/20)'; Extra = "Id=17,18,19,20; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=(Get-Date).AddDays(-30)" }
)
$crashCounts = @()
$bugcheckEvs = @()
foreach ($cd in $crashDefs) {
    $r = Get-EventsSafe -LogName 'System' -Extra $cd.Extra -Max 100 -Label $cd.Name
    $evs = @()
    if ($r.Ok) { $evs = @($r.Output | Where-Object { $_ }) }
    $crashCounts += $evs.Count
    if ($cd.Extra -match "WER-SystemErrorReporting") { $bugcheckEvs = $evs }
    $bsodLines.Add(("{0}: {1} event(s) in last 30 days" -f $cd.Name, $evs.Count))
    if (-not $r.Ok) { $bsodLines.Add(("   (query failed: {0})" -f (Short $r.Error 160))) }
    elseif ($evs.Count -eq 0 -and $r.Error -match 'denied') { $bsodLines.Add(("   (note: {0})" -f (Short $r.Error 160))) }
    $isKp41 = ($cd.Extra -match "ProviderName='Microsoft-Windows-Kernel-Power'")
    $showN = 8
    if ($isKp41) { $showN = 30 }
    foreach ($e in ($evs | Select-Object -First $showN)) {
        $bsodLines.Add(('   {0}  ID {1}  {2}' -f (Fmt-Date $e.TimeCreated), $e.Id, (Short $e.Message 300)))
        if ($isKp41) {
            $ed = Get-EventData $e.Xml
            $bcTxt = 'n/a'
            if ($ed.ContainsKey('BugcheckCode') -and ([string]$ed['BugcheckCode']).Trim() -ne '') {
                try {
                    $bcNum = [uint32]([int64]$ed['BugcheckCode'] -band 0xFFFFFFFFL)
                    if ($bcNum -eq 0) { $bcTxt = '0x0 (no bugcheck - hard hang, reset, or power loss)' }
                    else { $bcTxt = ('0x{0:x8} ({1})' -f $bcNum, $bcNum) }
                } catch { $bcTxt = [string]$ed['BugcheckCode'] }
            }
            $pbTxt = 'n/a'
            if ($ed.ContainsKey('PowerButtonTimestamp')) {
                $pbRaw = ([string]$ed['PowerButtonTimestamp']).Trim()
                $pbTxt = $pbRaw
                try {
                    $pbNum = [int64]$pbRaw
                    if ($pbNum -eq 0) { $pbTxt = '0 (power button not held)' }
                    else { $pbTxt = ('{0} ({1})' -f $pbNum, ([datetime]::FromFileTime($pbNum)).ToString('yyyy-MM-dd HH:mm:ss')) }
                } catch { }
            }
            $sleepTxt = 'n/a'
            if ($ed.ContainsKey('SleepInProgress')) { $sleepTxt = [string]$ed['SleepInProgress'] }
            $bsodLines.Add(('        BugcheckCode={0}  PowerButtonTimestamp={1}  SleepInProgress={2}' -f $bcTxt, $pbTxt, $sleepTxt))
        }
    }
    if ($evs.Count -gt $showN) { $bsodLines.Add(("   ... {0} more not shown" -f ($evs.Count - $showN))) }
    $bsodLines.Add('')
}
$bcClassic = Get-EventsSafe -LogName 'System' -Extra "Id=1001; ProviderName='BugCheck'; StartTime=(Get-Date).AddDays(-30)" -Max 50 -Label 'BugCheck provider'
$bcClassicEvs = @()
if ($bcClassic.Ok) { $bcClassicEvs = @($bcClassic.Output | Where-Object { $_ }) }
$allBugcheckEvs = @($bugcheckEvs) + @($bcClassicEvs)
if ($bcClassicEvs.Count -gt 0) {
    $bsodLines.Add(("BugCheck provider (1001): {0} event(s)" -f $bcClassicEvs.Count))
    foreach ($e in ($bcClassicEvs | Select-Object -First 5)) { $bsodLines.Add(('   {0}  {1}' -f (Fmt-Date $e.TimeCreated), (Short $e.Message 300))) }
    $bsodLines.Add('')
}

$bugCount  = [int]$crashCounts[0] + $bcClassicEvs.Count
$kpCount   = [int]$crashCounts[1]
$usCount   = [int]$crashCounts[2]
$wheaCount = [int]$crashCounts[3]
if ($bugCount -gt 0) { Add-Flag 'CRIT' "$bugCount BugCheck (BSOD) event(s) recorded in the last 30 days" }
if ($kpCount -gt 0)  { Add-Flag 'WARN' "$kpCount Kernel-Power 41 event(s) (unexpected shutdown / power loss / hard hang) in the last 30 days" }
if ($usCount -gt 0)  { Add-Flag 'WARN' "$usCount unexpected shutdown (Event 6008) event(s) in the last 30 days" }
if ($wheaCount -gt 0) { Add-Flag 'CRIT' "$wheaCount WHEA-Logger hardware error event(s) in the last 30 days (CPU/RAM/PCIe/storage hardware)" }

$winDir = $env:SystemRoot
if (-not $winDir) { $winDir = Join-Path $env:SystemDrive 'Windows' }
if (-not $env:SystemDrive -and -not $env:SystemRoot) { $winDir = 'C:\Windows' }
$miniDir = Join-Path $winDir 'Minidump'
$bsodLines.Add("Minidump folder ($miniDir):")
$minis = @()
if (Test-Path -LiteralPath $miniDir) {
    $listErr = $null
    try { $minis = @(Get-ChildItem -LiteralPath $miniDir -Filter '*.dmp' -File -ErrorAction Stop | Sort-Object LastWriteTime -Descending) }
    catch { $listErr = $_.Exception.Message }
    if ($listErr) {
        $bsodLines.Add(("   Unable to list minidumps: {0}{1}" -f (Short $listErr 160), $(if (-not $isAdmin) { ' (try running as Administrator)' } else { '' })))
    } elseif ($minis.Count -gt 0) {
        foreach ($m in ($minis | Select-Object -First 20)) {
            $bsodLines.Add(('   {0,-28} {1}  {2,10:N0} KB' -f $m.Name, $m.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), ($m.Length / 1KB)))
        }
        $recentMini = @($minis | Where-Object { $_.LastWriteTime -ge $since30 })
        if ($recentMini.Count -gt 0) { Add-Flag 'CRIT' ("{0} minidump file(s) in last 30 days (latest {1}, {2})" -f $recentMini.Count, $recentMini[0].Name, $recentMini[0].LastWriteTime.ToString('yyyy-MM-dd')) }
        else { Add-Flag 'INFO' ("{0} older minidump file(s) present (latest {1})" -f $minis.Count, $minis[0].LastWriteTime.ToString('yyyy-MM-dd')) }
    } else {
        $bsodLines.Add('   (no .dmp files)')
    }
} else {
    $bsodLines.Add('   (folder does not exist - no minidumps recorded)')
}
# Cross-check dump filenames named in BugCheck 1001 messages against files on disk.
$bsodLines.Add('BugCheck dump cross-check (Event 1001 "dump was saved in" vs files in Minidump):')
if ($listErr) {
    $bsodLines.Add('   Skipped: minidump folder could not be listed.')
} else {
    $onDisk = @{}
    foreach ($m in $minis) { $onDisk[$m.Name.ToLowerInvariant()] = $m }
    $referenced = @{}
    $refLines = New-Object System.Collections.Generic.List[string]
    $missing = 0
    foreach ($e in $allBugcheckEvs) {
        $msg = [string]$e.Message
        $names = @([regex]::Matches($msg, '(?i)([^\\/\s:"]+\.dmp)') | ForEach-Object { $_.Groups[1].Value })
        $code = ''
        $cm = [regex]::Match($msg, '0x[0-9a-fA-F]{8}')
        if ($cm.Success) { $code = $cm.Value }
        if ($names.Count -eq 0) {
            if ($msg -match '(?i)no dump|dump file could not|not saved') {
                $refLines.Add(('   {0}  BugCheck {1}: no dump file was saved (per event message)' -f (Fmt-Date $e.TimeCreated), (Val $code '')))
            }
            continue
        }
        foreach ($nm in ($names | Select-Object -Unique)) {
            $key = $nm.ToLowerInvariant()
            if ($referenced.ContainsKey($key)) { continue }
            $referenced[$key] = $true
            if ($onDisk.ContainsKey($key)) {
                $refLines.Add(('   {0}  BugCheck {1}: {2} - present on disk' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm))
            } else {
                $missing++
                $refLines.Add(('   {0}  BugCheck {1}: {2} - MISSING from {3} (deleted, moved, or overwritten)' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm, $miniDir))
            }
        }
    }
    $unref = 0
    foreach ($m in $minis) {
        if (-not $referenced.ContainsKey($m.Name.ToLowerInvariant())) {
            $unref++
            $refLines.Add(('   {0}  {1} - on disk but no matching BugCheck 1001 event in the last 30 days' -f $m.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $m.Name))
        }
    }
    if ($refLines.Count -eq 0) { $bsodLines.Add('   No BugCheck dump references and no minidump files to compare.') }
    else { foreach ($l in $refLines) { $bsodLines.Add($l) } }
    if ($missing -gt 0) { Add-Flag 'WARN' ("{0} dump file(s) named by BugCheck events are missing from the Minidump folder" -f $missing) }
    if ($unref -gt 0) { Add-Flag 'INFO' ("{0} minidump file(s) on disk have no matching BugCheck 1001 event in the last 30 days" -f $unref) }
}
$bsodLines.Add('')

$memDmp = Join-Path $winDir 'MEMORY.DMP'
if (Test-Path -LiteralPath $memDmp) {
    try {
        $md = Get-Item -LiteralPath $memDmp -ErrorAction Stop
        $bsodLines.Add(('MEMORY.DMP: present  {0}  {1}' -f $md.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), (Fmt-GB $md.Length)))
    } catch { $bsodLines.Add('MEMORY.DMP: present (details not readable)') }
} else {
    $bsodLines.Add('MEMORY.DMP: not present')
}
$liveKrnl = Join-Path $winDir 'LiveKernelReports'
if (Test-Path -LiteralPath $liveKrnl) {
    try {
        $lk = @(Get-ChildItem -LiteralPath $liveKrnl -Recurse -Filter '*.dmp' -File -ErrorAction Stop | Sort-Object LastWriteTime -Descending)
        $bsodLines.Add(("LiveKernelReports dumps: {0}" -f $lk.Count))
        foreach ($l in ($lk | Select-Object -First 5)) { $bsodLines.Add(('   {0}  {1}  {2,10:N0} KB' -f $l.FullName.Replace($liveKrnl, ''), $l.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), ($l.Length / 1KB))) }
        $lkRecent = @($lk | Where-Object { $_.LastWriteTime -ge $since30 })
        if ($lkRecent.Count -gt 0) { Add-Flag 'INFO' ("{0} LiveKernelReports dump(s) in last 30 days (hardware/driver watchdog events)" -f $lkRecent.Count) }
    } catch { }
}

# ----------------------------------------------------- event log summary ----
Write-Host '   - Event Viewer Critical/Error (14 days)'
$evtLines = New-Object System.Collections.Generic.List[string]
foreach ($logName in @('System', 'Application')) {
    $cmd = "Get-WinEvent -FilterHashtable @{ LogName='$logName'; Level=1,2; StartTime=(Get-Date).AddDays(-14) } -MaxEvents 3000 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message"
    $r = Invoke-Safe -TimeoutSec 25 -Label "$logName event log" -Script ([scriptblock]::Create($cmd))
    $evs = @()
    if ($r.Ok) { $evs = @($r.Output | Where-Object { $_ }) }
    $capNote = ''
    if ($evs.Count -ge 3000) { $capNote = ' (capped at 3000 scanned)' }
    $evtLines.Add(("{0} log: {1} Critical/Error event(s) in last 14 days{2}" -f $logName, $evs.Count, $capNote))
    if (-not $r.Ok) { $evtLines.Add(("   (query failed: {0})" -f (Short $r.Error 160))) }
    elseif ($evs.Count -eq 0 -and $r.Error) { $evtLines.Add(("   (note: {0})" -f (Short $r.Error 160))) }
    if ($evs.Count -gt 0) {
        $groups = @($evs | Group-Object { '{0}|{1}|{2}' -f $_.ProviderName, $_.Id, $_.LevelDisplayName } | Sort-Object Count -Descending)
        $evtLines.Add(("   Grouped by Provider + Event ID + Level (top {0} of {1} groups):" -f [math]::Min(25, $groups.Count), $groups.Count))
        $evtLines.Add(('   {0,5}  {1,-19}  {2,-8}  {3,-6}  {4}' -f 'Count', 'Latest', 'Level', 'EvtID', 'Provider  |  Sample message'))
        foreach ($g in ($groups | Select-Object -First 25)) {
            $latest = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            $gMax = 220
            if ($latest.ProviderName -in @('Application Error', 'Application Hang', '.NET Runtime', 'Windows Error Reporting')) { $gMax = 600 }
            $evtLines.Add(('   {0,5}  {1,-19}  {2,-8}  {3,-6}  {4}  |  {5}' -f $g.Count, $latest.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $latest.LevelDisplayName, $latest.Id, $latest.ProviderName, (Short $latest.Message $gMax)))
        }
        $rawN = 15; if ($logName -eq 'Application') { $rawN = 10 }
        $evtLines.Add('')
        $evtLines.Add(("   Most recent {0} raw {1} Critical/Error events:" -f $rawN, $logName))
        foreach ($e in ($evs | Select-Object -First $rawN)) {
            $eMax = 220
            if ($e.ProviderName -in @('Application Error', 'Application Hang', '.NET Runtime', 'Windows Error Reporting')) { $eMax = 600 }
            $evtLines.Add(('   {0}  {1,-8}  {2} {3}: {4}' -f $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $e.LevelDisplayName, $e.ProviderName, $e.Id, (Short $e.Message $eMax)))
        }
        # volmgr 46/161/162 are crash-dump creation events logged around a BSOD, not disk errors.
        $volmgrDump = @($evs | Where-Object { $_.ProviderName -eq 'volmgr' -and $_.Id -in @(46, 161, 162) })
        $diskErr = @($evs | Where-Object { ($_.ProviderName -match '^(disk|Ntfs|storahci|stornvme|iaStorA|iaStorAC|volmgr|Microsoft-Windows-Ntfs)$') -and -not ($_.ProviderName -eq 'volmgr' -and $_.Id -in @(46, 161, 162)) })
        if ($logName -eq 'System' -and $volmgrDump.Count -gt 0) {
            $ids = (@($volmgrDump | ForEach-Object { [string]$_.Id } | Select-Object -Unique | Sort-Object) -join '/')
            Add-Flag 'INFO' ("{0} volmgr crash-dump event(s) ({1}) in the last 14 days - dump-file creation around BSODs, not disk errors" -f $volmgrDump.Count, $ids)
        }
        if ($diskErr.Count -gt 0) {
            Add-Flag 'WARN' ("{0} disk/NTFS/storage controller error event(s) in the {1} log (last 14 days) - check drive health/cables" -f $diskErr.Count, $logName)
        }
        if ($logName -eq 'System') {
            $crit = @($evs | Where-Object { $_.LevelDisplayName -eq 'Critical' })
            if ($crit.Count -gt 0) { Add-Flag 'INFO' ("{0} Critical-level System event(s) in the last 14 days" -f $crit.Count) }
        }
    }
    $evtLines.Add('')
}

# ------------------------------------------------------------- drivers ------
Write-Host '   - Drivers (storage / display / network)'
$drvLines = New-Object System.Collections.Generic.List[string]

$drvLines.Add('Storage driver files (System32\drivers):')
$drvDir = Join-Path $winDir 'System32\drivers'
foreach ($dn in @('stornvme.sys', 'storahci.sys', 'iastorac.sys', 'iastorA.sys', 'disk.sys', 'storport.sys', 'partmgr.sys')) {
    $fp = Join-Path $drvDir $dn
    if (Test-Path -LiteralPath $fp) {
        try {
            $vi = (Get-Item -LiteralPath $fp -ErrorAction Stop).VersionInfo
            $fv = Val $vi.FileVersion
            $pv = Val $vi.ProductVersion
            $extra = ''
            if ($pv -ne 'n/a' -and $pv -ne $fv) { $extra = "  (product {0})" -f $pv }
            $drvLines.Add(('  {0,-14} {1}{2}' -f $dn, $fv, $extra))
        } catch { $drvLines.Add(('  {0,-14} present (version not readable)' -f $dn)) }
    } elseif ($dn -eq 'stornvme.sys') {
        $drvLines.Add(('  {0,-14} not present' -f $dn))
    }
}

$drvLines.Add('')
$drvLines.Add('Signed drivers - Display / Network / Storage (Win32_PnPSignedDriver):')
$sdRes = Invoke-Safe -TimeoutSec 25 -Label 'Win32_PnPSignedDriver' -Script {
    Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop |
        Where-Object { $_.DeviceClass -in @('DISPLAY', 'NET', 'SCSIADAPTER', 'HDC', 'DISKDRIVE', 'STORAGE') -and $_.DeviceName } |
        Select-Object DeviceClass, DeviceName, DriverVersion, DriverDate, Manufacturer, DriverProviderName, InfName
}
if ($sdRes.Ok -and @($sdRes.Output | Where-Object { $_ }).Count -gt 0) {
    $sd = @($sdRes.Output | Where-Object { $_ })
    $classOrder = @{ 'DISPLAY' = 1; 'SCSIADAPTER' = 2; 'HDC' = 2; 'DISKDRIVE' = 2; 'STORAGE' = 2; 'NET' = 3 }
    $sd = @($sd | Sort-Object @{ Expression = { $classOrder[([string]$_.DeviceClass).ToUpperInvariant()] } }, DeviceClass, DeviceName)
    $drvLines.Add(('  {0,-12} {1,-52} {2,-20} {3,-10} {4}' -f 'Class', 'Device', 'DriverVersion', 'Date', 'Provider / Manufacturer'))
    $shown = 0
    $seen = @{}
    foreach ($d in $sd) {
        $key = ('{0}|{1}|{2}' -f $d.DeviceClass, $d.DeviceName, $d.DriverVersion).ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if ($shown -ge 40) { $drvLines.Add('  ... more drivers not shown (limit 40)'); break }
        $dd = 'n/a'
        if ($d.DriverDate) { try { $dd = ([datetime]$d.DriverDate).ToString('yyyy-MM-dd') } catch { } }
        $prov = Val $d.DriverProviderName (Val $d.Manufacturer)
        $drvLines.Add(('  {0,-12} {1,-52} {2,-20} {3,-10} {4}' -f (Val $d.DeviceClass), (Short $d.DeviceName 52), (Val $d.DriverVersion), $dd, (Short $prov 40)))
        $shown++
    }
    $basicDisplay = @($sd | Where-Object { $_.DeviceClass -eq 'DISPLAY' -and $_.DeviceName -match 'Basic Display' })
    $realDisplay = @($sd | Where-Object { $_.DeviceClass -eq 'DISPLAY' -and $_.DeviceName -notmatch 'Basic Display|Basic Render|Remote Display|Hyper-V' })
    if ($basicDisplay.Count -gt 0 -and $realDisplay.Count -eq 0) {
        Add-Flag 'INFO' 'Only the Microsoft Basic Display Adapter driver is installed (no vendor GPU driver found)'
    }
} else {
    $why = $sdRes.Error
    $drvLines.Add(('  Unavailable ({0})' -f (Short $why 160)))
}
$drvLines.Add('')

# ----------------------------------------------------- PnP devices ----------
Write-Host '   - Device Manager (PnP) errors'
$pnpLines = New-Object System.Collections.Generic.List[string]
$pnpMap = @{
    1 = 'Not configured correctly'; 3 = 'Driver corrupted or low memory'; 10 = 'Device cannot start';
    12 = 'Not enough free resources'; 14 = 'Restart required'; 16 = 'Cannot identify all resources';
    18 = 'Reinstall drivers'; 19 = 'Registry configuration incomplete/damaged'; 21 = 'Windows removing device';
    22 = 'Device is disabled'; 24 = 'Device not present / not working / missing drivers'; 28 = 'Drivers not installed';
    29 = 'Disabled in firmware (BIOS/UEFI)'; 31 = 'Not working properly (driver problem)'; 32 = 'Driver disabled (start type)';
    33 = 'Cannot determine required resources'; 34 = 'Requires manual configuration'; 35 = 'Firmware lacks info for device';
    36 = 'PCI interrupt conflict'; 37 = 'Driver returned failure on initialization'; 38 = 'Previous driver instance still in memory';
    39 = 'Driver corrupted or missing'; 40 = 'Registry service key info invalid'; 41 = 'Driver loaded but device not found';
    42 = 'Duplicate device already running'; 43 = 'Windows stopped device (reported problems)'; 44 = 'Application/service shut down device';
    45 = 'Not connected (previously attached)'; 46 = 'Cannot gain access (OS shutting down)'; 47 = 'Prepared for safe removal';
    48 = 'Driver blocked (known problem)'; 49 = 'Registry hive too large'; 50 = 'Cannot apply properties';
    51 = 'Waiting on another device'; 52 = 'Driver signature cannot be verified'; 53 = 'Reserved for debugger'; 54 = 'Device reset'
}
$pnpRes = Invoke-Safe -TimeoutSec 20 -Label 'PnP device query' -Script {
    Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | Where-Object { $_.ConfigManagerErrorCode -ne 0 -and $null -ne $_.ConfigManagerErrorCode } |
        Select-Object Name, DeviceID, PNPClass, ConfigManagerErrorCode, Status
}
$badPnp = @()
if ($pnpRes.Ok) { $badPnp = @($pnpRes.Output | Where-Object { $_ }) }
if ($badPnp.Count -eq 0) {
    $pnpLines.Add('No devices with Device Manager error codes.')
} else {
    $pnpLines.Add(("{0} device(s) reporting a non-zero ConfigManagerErrorCode:" -f $badPnp.Count))
    foreach ($p in ($badPnp | Sort-Object ConfigManagerErrorCode | Select-Object -First 40)) {
        $code = [int]$p.ConfigManagerErrorCode
        $desc = 'Unknown code'
        if ($pnpMap.ContainsKey($code)) { $desc = $pnpMap[$code] }
        $pnpLines.Add(('   Code {0,-3} ({1})  [{2}]  {3}' -f $code, $desc, (Val $p.PNPClass 'n/a'), (Val $p.Name)))
        $pnpLines.Add(('            {0}' -f (Short $p.DeviceID 150)))
    }
    $realBad = @($badPnp | Where-Object { [int]$_.ConfigManagerErrorCode -ne 22 -and [int]$_.ConfigManagerErrorCode -ne 45 })
    if ($realBad.Count -gt 0) { Add-Flag 'WARN' ("{0} Device Manager device(s) with error codes (excluding disabled/not-connected)" -f $realBad.Count) }
    $disabled = $badPnp.Count - $realBad.Count
    if ($disabled -gt 0) { Add-Flag 'INFO' "$disabled PnP device(s) disabled or previously connected (codes 22/45)" }
}

# ----------------------------------------- updates / pending reboot / AV ----
Write-Host '   - Windows Update / pending reboot / Defender'
$updLines = New-Object System.Collections.Generic.List[string]
$pendingReasons = @()
if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pendingReasons += 'CBS RebootPending' }
if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pendingReasons += 'WindowsUpdate RebootRequired' }
if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Updates\UpdateExeVolatile') { $pendingReasons += 'UpdateExeVolatile' }
$pfro = Get-RegValueSafe 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
$pfroCount = 0
if ($pfro) { $pfroCount = @($pfro | Where-Object { $_ }).Count }
$pendStr = 'No (CBS/WU keys clear)'
if ($pendingReasons.Count -gt 0) { $pendStr = 'YES - ' + ($pendingReasons -join ', ') }
$updLines.Add(('Pending Reboot     : {0}' -f $pendStr))
$updLines.Add(('PendingFileRename  : {0} pending rename/delete entries' -f $pfroCount))
if ($pendingReasons.Count -gt 0) { Add-Flag 'WARN' ('Reboot pending for updates: ' + ($pendingReasons -join ', ')) }
elseif ($pfroCount -gt 0) { $updLines.Add('   (PendingFileRenameOperations is often set by installers/AV; reboot if issues persist)') }

$hf = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue)
$hfSorted = @($hf | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]'1900-01-01' } } -Descending)
$updLines.Add(("Recent HotFixes (top 10 of {0}):" -f $hf.Count))
foreach ($h in ($hfSorted | Select-Object -First 10)) {
    $updLines.Add(('   {0,-12} {1,-18} {2}' -f (Val $h.HotFixID), (Val $h.Description), (Val $h.InstalledOn)))
}

$defRes = Invoke-Safe -TimeoutSec 15 -Label 'Defender status' -Script {
    Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AMRunningMode, AntivirusSignatureLastUpdated, AntivirusSignatureAge, QuickScanEndTime, FullScanEndTime, IsTamperProtected
}
if ($defRes.Ok -and $defRes.Output.Count -gt 0 -and $defRes.Output[0]) {
    $d = $defRes.Output[0]
    $updLines.Add(('Defender           : AV Enabled={0}; Real-Time={1}; Service={2}; Mode={3}; TamperProtected={4}' -f $d.AntivirusEnabled, $d.RealTimeProtectionEnabled, $d.AMServiceEnabled, (Val $d.AMRunningMode), (Val $d.IsTamperProtected)))
    $updLines.Add(('Defender Sigs      : Updated {0} (age {1} days); Last quick scan {2}; Last full scan {3}' -f (Fmt-Date $d.AntivirusSignatureLastUpdated), (Val $d.AntivirusSignatureAge), (Fmt-Date $d.QuickScanEndTime), (Fmt-Date $d.FullScanEndTime)))
    $mode = [string]$d.AMRunningMode
    if (-not $mode -or $mode -match 'Normal') {
        if ((-not $d.AntivirusEnabled) -or (-not $d.RealTimeProtectionEnabled)) { Add-Flag 'WARN' 'Microsoft Defender antivirus or real-time protection is DISABLED' }
    } else {
        $updLines.Add(('   (Defender running mode "{0}" - a third-party AV is likely active)' -f $mode))
    }
    try { if ($null -ne $d.AntivirusSignatureAge -and [int]$d.AntivirusSignatureAge -gt 7 -and $d.AntivirusEnabled) { Add-Flag 'INFO' ("Defender signatures are {0} days old" -f $d.AntivirusSignatureAge) } } catch { }
} else {
    $updLines.Add(('Defender           : status unavailable ({0})' -f (Short $(if ($defRes.Error) { $defRes.Error } else { 'no data' }) 140)))
}
$avRes = Invoke-Safe -TimeoutSec 8 -Label 'SecurityCenter AV' -Script {
    Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName, productState
}
if ($avRes.Ok -and $avRes.Output.Count -gt 0) {
    foreach ($a in @($avRes.Output)) {
        if (-not $a) { continue }
        $state = 'unknown'
        try {
            $hex = '{0:X6}' -f [int]$a.productState
            if ($hex.Substring(2, 2) -in @('10', '11')) { $state = 'enabled' } else { $state = 'disabled' }
        } catch { }
        $updLines.Add(('Registered AV      : {0} ({1})' -f (Val $a.displayName), $state))
    }
}

# ---------------------------------------------------------- processes -------
Write-Host '   - Processes / resource usage'
$procLines = New-Object System.Collections.Generic.List[string]
$cpuLoad = $null
try { $cpuLoad = [math]::Round((Get-CimInstance Win32_Processor -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average).Average, 0) } catch { }
$memUsedPct = $null
if ($os -and $os.TotalVisibleMemorySize -gt 0) { $memUsedPct = [math]::Round(100 * (1 - ([double]$os.FreePhysicalMemory / [double]$os.TotalVisibleMemorySize)), 1) }
$procs = @(Get-Process -ErrorAction SilentlyContinue)
$procLines.Add(('Overall CPU Load   : {0}%' -f (Val $cpuLoad)))
$procLines.Add(('Memory Used        : {0}% of {1} GB' -f (Val $memUsedPct), (Val $totalRamGB)))
if ($os) {
    $commitTotal = [math]::Round([double]$os.TotalVirtualMemorySize / 1MB, 1)
    $commitFree = [math]::Round([double]$os.FreeVirtualMemory / 1MB, 1)
    $procLines.Add(('Commit (RAM+Page)  : {0} GB total, {1} GB free' -f $commitTotal, $commitFree))
}
$procLines.Add(('Process Count      : {0}' -f $procs.Count))
if ($null -ne $memUsedPct -and $memUsedPct -ge 90) { Add-Flag 'WARN' "Memory usage is high ($memUsedPct%)" }
$procLines.Add('')
$procLines.Add('Top 10 by RAM (Working Set):')
$procLines.Add(('   {0,-32} {1,7} {2,10} {3,10}' -f 'Process', 'PID', 'RAM MB', 'CPU sec'))
foreach ($p in ($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 10)) {
    $cpuSec = ''
    try { if ($null -ne $p.CPU) { $cpuSec = '{0:N0}' -f $p.CPU } } catch { }
    $procLines.Add(('   {0,-32} {1,7} {2,10:N0} {3,10}' -f (Short $p.ProcessName 32), $p.Id, ($p.WorkingSet64 / 1MB), $cpuSec))
}
$procLines.Add('')
$procLines.Add('Top 10 by cumulative CPU time:')
$procLines.Add(('   {0,-32} {1,7} {2,10} {3,10}' -f 'Process', 'PID', 'CPU sec', 'RAM MB'))
foreach ($p in ($procs | Where-Object { $null -ne $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 10)) {
    $procLines.Add(('   {0,-32} {1,7} {2,10:N0} {3,10:N0}' -f (Short $p.ProcessName 32), $p.Id, $p.CPU, ($p.WorkingSet64 / 1MB)))
}

# ------------------------------------------------------------ network -------
Write-Host '   - Network / reachability'
$netLines = New-Object System.Collections.Generic.List[string]
$gwList = @()
$cfgRes = Invoke-Safe -TimeoutSec 12 -Label 'Network configuration' -Script {
    Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.NetAdapter.Status -eq 'Up' } | ForEach-Object {
        [pscustomobject]@{
            Name = $_.InterfaceAlias; Desc = $_.InterfaceDescription
            IPv4 = (@($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ', ')
            GW = (@($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ', ')
            DNS = (@($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses }) -join ', ')
            MAC = $_.NetAdapter.MacAddress; Speed = $_.NetAdapter.LinkSpeed; DHCP = [string]$_.NetIPv4Interface.Dhcp
        }
    }
}
if ($cfgRes.Ok -and $cfgRes.Output.Count -gt 0) {
    foreach ($n in @($cfgRes.Output)) {
        if (-not $n) { continue }
        $netLines.Add(('Adapter : {0} ({1})' -f (Val $n.Name), (Val $n.Desc)))
        $netLines.Add(('   IPv4 {0}  Gateway {1}  DNS {2}' -f (Val $n.IPv4), (Val $n.GW 'none'), (Val $n.DNS 'none')))
        $netLines.Add(('   Link {0}  MAC {1}  DHCP {2}' -f (Val $n.Speed), (Val $n.MAC), (Val $n.DHCP)))
        foreach ($g in ((Val $n.GW '') -split ',\s*')) { if ($g) { $gwList += $g } }
    }
} else {
    $adapters = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)
    foreach ($a in $adapters) {
        $netLines.Add(('Adapter : {0}' -f (Val $a.Description)))
        $netLines.Add(('   IP {0}  Gateway {1}  DNS {2}  MAC {3}' -f (@($a.IPAddress) -join ', '), (@($a.DefaultIPGateway) -join ', '), (@($a.DNSServerSearchOrder) -join ', '), (Val $a.MACAddress)))
        foreach ($g in @($a.DefaultIPGateway)) { if ($g -and $g -match '^\d+\.\d+\.\d+\.\d+$') { $gwList += $g } }
    }
    if ($adapters.Count -eq 0) { $netLines.Add('No active IP-enabled adapters found.') }
}
$gwList = @($gwList | Select-Object -Unique)

function Test-PingFast {
    param([string]$Target, [int]$TimeoutMs = 1500)
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        $reply = $ping.Send($Target, $TimeoutMs)
        if ($reply.Status -eq 'Success') { return ('OK ({0} ms)' -f $reply.RoundtripTime) }
        return ('FAIL (' + $reply.Status + ')')
    } catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        return ('FAIL (' + (Short $inner.Message 80) + ')')
    }
}
$netLines.Add('')
$netLines.Add('Reachability (1 packet, 1.5 s timeout):')
$gwOk = $false
if ($gwList.Count -eq 0) { $netLines.Add('   Default gateway : none configured'); Add-Flag 'WARN' 'No default gateway configured on any active adapter' }
foreach ($g in $gwList) {
    $res = Test-PingFast $g
    $netLines.Add(('   Default gateway {0,-15} : {1}' -f $g, $res))
    if ($res -like 'OK*') { $gwOk = $true }
}
if ($gwList.Count -gt 0 -and -not $gwOk) { Add-Flag 'INFO' 'Default gateway did not answer ping (may block ICMP - not conclusive)' }
$inet = Test-PingFast '1.1.1.1'
$netLines.Add(('   Internet 1.1.1.1            : {0}' -f $inet))
$dnsRes = 'FAIL'
try {
    $task = [System.Net.Dns]::GetHostAddressesAsync('microsoft.com')
    if ($task.Wait(3000)) {
        $addrs = @($task.Result | ForEach-Object { $_.IPAddressToString })
        if ($addrs.Count -gt 0) { $dnsRes = 'OK -> ' + ($addrs -join ', ') }
    } else { $dnsRes = 'FAIL (timeout 3 s)' }
} catch {
    $inner = $_.Exception
    while ($inner.InnerException) { $inner = $inner.InnerException }
    $dnsRes = 'FAIL (' + (Short $inner.Message 100) + ')'
}
$netLines.Add(('   DNS lookup microsoft.com    : {0}' -f $dnsRes))
if ($inet -notlike 'OK*' -and $dnsRes -notlike 'OK*') { Add-Flag 'WARN' 'No internet reachability: ping to 1.1.1.1 and DNS lookup both failed' }
elseif ($dnsRes -notlike 'OK*') { Add-Flag 'WARN' 'DNS lookup for microsoft.com failed (possible DNS problem)' }

# ------------------------------------------------------- build the report ---
$elapsed = [math]::Round($swTotal.Elapsed.TotalSeconds, 1)
if ($Flags.Count -eq 0) { Add-Flag 'OK' 'No automatic warnings detected by collector checks' }

$header = New-Object System.Text.StringBuilder
[void]$header.AppendLine('CLERYC TRIAGE - PORTABLE USB TRIAGE REPORT (Windows)')
[void]$header.AppendLine(('Generated       : {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
[void]$header.AppendLine(('Computer        : {0}' -f $env:COMPUTERNAME))
[void]$header.AppendLine(('Privilege Level : {0}' -f $privLabel))
[void]$header.AppendLine(('PowerShell      : {0} ({1})' -f $psVer, $PSVersionTable.PSEdition))
[void]$header.AppendLine(('Redacted        : {0}' -f [bool]$Redact))
[void]$header.AppendLine('Collector       : Cleryc Triage v1.1 by Cleryc Labs (read-only; no customer settings changed)')
[void]$header.AppendLine('')
[void]$header.AppendLine(('=' * 78))
[void]$header.AppendLine('  AUTO-FLAGS SUMMARY')
[void]$header.AppendLine(('=' * 78))
foreach ($f in $Flags) { [void]$header.AppendLine("  $f") }
if (-not $isAdmin) { [void]$header.AppendLine('  [NOTE] Standard User mode - SMART/reliability counters and some logs may be limited; re-run as Administrator for full data.') }
if ($Notes.Count -gt 0) {
    [void]$header.AppendLine('')
    [void]$header.AppendLine('  Collector notes:')
    foreach ($n in $Notes) { [void]$header.AppendLine("   - $n") }
}

Add-Section 'SYSTEM / OS / BIOS / HARDWARE'
foreach ($l in $sysLines) { Add-L $l }
Add-Section 'DISKS & DRIVE HEALTH'
foreach ($l in $diskLines) { Add-L $l }
Add-Section 'BSOD / BUGCHECK / CRASH HISTORY (last 30 days)'
foreach ($l in $bsodLines) { Add-L $l }
Add-Section 'EVENT VIEWER - CRITICAL & ERROR EVENTS (last 14 days)'
foreach ($l in $evtLines) { Add-L $l }
Add-Section 'DRIVERS - STORAGE / DISPLAY / NETWORK'
foreach ($l in $drvLines) { Add-L $l }
Add-Section 'DEVICE MANAGER - FAILING / ERRORED PNP DEVICES'
foreach ($l in $pnpLines) { Add-L $l }
Add-Section 'WINDOWS UPDATE / PENDING REBOOT / DEFENDER'
foreach ($l in $updLines) { Add-L $l }
Add-Section 'PROCESSES / RESOURCE USAGE'
foreach ($l in $procLines) { Add-L $l }
Add-Section 'NETWORK / IP / DNS / GATEWAY REACHABILITY'
foreach ($l in $netLines) { Add-L $l }
Add-L ''
Add-L ('=' * 78)
Add-L ("  END OF REPORT - collection took $elapsed s")
Add-L ('=' * 78)

$report = $header.ToString() + $script:Body.ToString()

# ------------------------------------------------------------- redaction ----
if ($Redact) {
    # Serial numbers (BIOS, baseboard, system, DIMM, disks)
    foreach ($s in (@($Serials) | Where-Object { $_ } | Select-Object -Unique | Sort-Object Length -Descending)) {
        if ($s.Length -ge 4 -and $s -notmatch '^(To Be Filled|Default string|System Serial|None|0+|Not Specified)') {
            $report = $report.Replace($s, '[REDACTED-SERIAL]')
        }
    }
    $report = [regex]::Replace($report, '(?im)^(\s*Serial(?: Number)?\s*[:=]\s*)(?!\[REDACTED)(\S.*)$', '$1[REDACTED-SERIAL]')
    $report = [regex]::Replace($report, '(Serial=)(?!\[REDACTED|n/a)\S+', '$1[REDACTED-SERIAL]')
    $report = [regex]::Replace($report, '\bSN\s+(?!\[REDACTED|n/a)\S+', 'SN [REDACTED-SERIAL]')

    # Emails first (before usernames, so the local part is not partially masked)
    $report = [regex]::Replace($report, '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}', '[REDACTED-EMAIL]')

    # Usernames: current user, logged-on user, and any C:\Users\<name> path component
    $users = New-Object System.Collections.Generic.List[string]
    if ($env:USERNAME) { $users.Add($env:USERNAME) }
    if ($cs -and $cs.UserName) { $users.Add((($cs.UserName -split '\\')[-1])) }
    foreach ($m in [regex]::Matches($report, '(?i)[A-Z]:\\Users\\([^\\\s"''/:]+)')) { $users.Add($m.Groups[1].Value) }
    $skip = @('Public', 'Default', 'Default User', 'All Users', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'defaultuser0')
    foreach ($u in (@($users) | Where-Object { $_ } | Select-Object -Unique | Sort-Object Length -Descending)) {
        if ($u.Length -lt 3 -or $skip -contains $u) { continue }
        $report = [regex]::Replace($report, ('(?i)(?<![A-Za-z0-9])' + [regex]::Escape($u) + '(?![A-Za-z0-9])'), '[REDACTED-USER]')
    }
    $report = [regex]::Replace($report, '(?im)^(\s*Logged-on User\s*:\s*)(?!\s*(n/a\s*$|\[REDACTED)).+$', '$1[REDACTED-USER]')

    # IPv4 addresses (preserve loopback / unspecified / subnet masks)
    $report = [regex]::Replace($report, '\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b', {
        param($m)
        $ip = $m.Value
        if ($ip -match '^(127\.|0\.0\.0\.0$|255\.)') { return $ip }
        $kind = 'public'
        if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)') { $kind = 'private' }
        return "[REDACTED-IP:$kind]"
    })
    # MAC addresses
    $report = [regex]::Replace($report, '\b([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '[REDACTED-MAC]')
}

# Cap report size (~200 KB) while keeping the summary and section beginnings
$maxChars = 200000
if ($report.Length -gt $maxChars) {
    $report = $report.Substring(0, $maxChars) + [Environment]::NewLine + '[... report truncated at 200 KB ...]' + [Environment]::NewLine
}

# ------------------------------------------------------------- save report --
try {
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
} catch {
    Write-Host ("  Could not create output folder '{0}': {1}" -f $OutputDir, $_.Exception.Message) -ForegroundColor Red
    $OutputDir = Join-Path $env:TEMP 'cleryc-triage-reports'
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    Write-Host "  Falling back to $OutputDir" -ForegroundColor Yellow
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$compSafe = ([string]$env:COMPUTERNAME) -replace '[^A-Za-z0-9_\-]', '_'
if (-not $compSafe) { $compSafe = 'PC' }
$reportPath = Join-Path $OutputDir ("triage-report-{0}-{1}.txt" -f $compSafe, $stamp)
try {
    [System.IO.File]::WriteAllText($reportPath, $report, (New-Object System.Text.UTF8Encoding($true)))
} catch {
    $OutputDir = Join-Path $env:TEMP 'cleryc-triage-reports'
    New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction SilentlyContinue | Out-Null
    $reportPath = Join-Path $OutputDir ("triage-report-{0}-{1}.txt" -f $compSafe, $stamp)
    [System.IO.File]::WriteAllText($reportPath, $report, (New-Object System.Text.UTF8Encoding($true)))
    Write-Host '  USB folder not writable - report saved to TEMP instead.' -ForegroundColor Yellow
}

$sizeKB = [math]::Round((Get-Item -LiteralPath $reportPath).Length / 1KB, 1)
$totalSec = [math]::Round($swTotal.Elapsed.TotalSeconds, 1)
Write-Host ''
Write-Host '  ---------------- AUTO-FLAGS ----------------' -ForegroundColor Cyan
foreach ($f in $Flags) {
    $color = 'Gray'
    if ($f.StartsWith('[CRIT]')) { $color = 'Red' } elseif ($f.StartsWith('[WARN]')) { $color = 'Yellow' } elseif ($f.StartsWith('[OK]')) { $color = 'Green' }
    Write-Host "  $f" -ForegroundColor $color
}
if (-not $isAdmin) { Write-Host '  [NOTE] Standard User mode - re-run as Administrator for SMART counters / full logs.' -ForegroundColor Yellow }
Write-Host '  --------------------------------------------' -ForegroundColor Cyan
Write-Host ("  Report saved : {0}" -f $reportPath) -ForegroundColor Green
Write-Host ("  File size    : {0} KB" -f $sizeKB)
Write-Host ("  Elapsed      : {0} s" -f $totalSec)
Write-Host '  Drop this .txt file into your analysis tool or AI assistant for root-cause analysis and ticket notes.'
Write-Host ''
