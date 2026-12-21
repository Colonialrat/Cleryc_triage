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
    # Some drives report a trailing '.' or similar padding after the serial.
    return $s.Trim().TrimEnd('.', ' ').Trim()
}

# Formats a memory speed; 0 / blank means "not reported" rather than 0 MT/s.
function Fmt-Speed {
    param($V)
    if ($null -eq $V -or ([string]$V).Trim() -eq '') { return 'n/a' }
    try { if ([int]$V -le 0) { return 'n/a' } } catch { }
    return ([string]$V).Trim()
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

function Invoke-CmdSafe {
    param([string]$Exe, [string]$Arguments = '', [int]$TimeoutSec = 10, [string]$Label = 'command')
    $full = Join-Path $env:SystemRoot ('System32\' + $Exe)
    if (-not (Test-Path -LiteralPath $full)) { $full = $Exe }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $full
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = $null
    try {
        $p = [System.Diagnostics.Process]::Start($psi)
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { }
            Add-Note "$Label timed out after $TimeoutSec s (skipped)."
            return [pscustomobject]@{ Ok = $false; Text = ''; Error = "timeout after $TimeoutSec s" }
        }
        $txt = $outTask.Result
        $err = $errTask.Result
        return [pscustomobject]@{ Ok = $true; Text = [string]$txt; Error = [string]$err }
    } catch {
        return [pscustomobject]@{ Ok = $false; Text = ''; Error = $_.Exception.Message }
    } finally {
        if ($p) { try { $p.Dispose() } catch { } }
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
    $rated = Fmt-Speed $d.Speed
    $conf = Fmt-Speed $d.ConfiguredClockSpeed
    $spdStatus = 'speed status unknown'
    try {
        if ($rated -ne 'n/a' -and $conf -ne 'n/a') {
            $rN = [int]$rated; $cN = [int]$conf
            if ($cN -eq $rN) { $spdStatus = 'at rated' }
            elseif ($cN -lt $rN) { $spdStatus = 'below rated (JEDEC)' }
            else { $spdStatus = 'above rated'; $script:RamAboveRated = $true }
        }
    } catch { }
    $sysLines.Add(("  DIMM #{0}  Locator={1}  Bank={2}  {3}  {4}  rated {5} MT/s  configured {6} MT/s  [{7}]  voltage {8}  {9} {10}  SN {11}" -f ($dimmIdx), $loc, $bank, (Fmt-GB $d.Capacity), $mtName, $rated, $conf, $spdStatus, (Fmt-mV $d.ConfiguredVoltage), (Val $d.Manufacturer), (Val $d.PartNumber), (Val (Clean-Serial $d.SerialNumber))))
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
            BusType = [string]$pd.BusType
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
        $rcVals = @($r.Temp, $r.TempMax, $r.Wear, $r.ReadErrTotal, $r.ReadErrUncorr, $r.WriteErrTotal, $r.WriteErrUncorr, $r.PowerOnHours)
        $rcHasAny = $false
        foreach ($rv in $rcVals) { if ($null -ne $rv -and ([string]$rv).Trim() -ne '') { $rcHasAny = $true; break } }
        if (-not $rcHasAny) {
            $diskLines.Add(('  #{0} {1}: no reliability counters reported (common for USB flash drives and some controllers)' -f $r.Id, (Val $r.Name)))
            continue
        }
        $isUsb = ([string]$r.BusType -match '(?i)USB') -or ([string]$r.BusType -eq '7')
        $errsEmpty = $true
        foreach ($rv in @($r.ReadErrTotal, $r.ReadErrUncorr, $r.WriteErrTotal, $r.WriteErrUncorr, $r.PowerOnHours)) {
            if ($null -ne $rv -and ([string]$rv).Trim() -ne '') { $errsEmpty = $false; break }
        }
        $tempEmpty = ($null -eq $r.Temp) -or ([string]$r.Temp).Trim() -eq '' -or ([string]$r.Temp).Trim() -eq '0'
        if ($isUsb -and $errsEmpty -and $tempEmpty) {
            $diskLines.Add(('  #{0} {1}: not reported (USB)' -f $r.Id, (Val $r.Name)))
            $rcAny = $true
            continue
        }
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
    if ($why -match 'not supported|Not supported|Invalid class|0x80041010|not found') {
        $diskLines.Add('  Not supported on this system (NVMe, USB and RAID/VMD drives usually do not expose the legacy SMART predict class). Use the reliability counters above or the vendor tool.')
    } else {
        $diskLines.Add(('  Unavailable ({0}). NVMe/USB/RAID drives often do not expose this class.' -f (Short $why 160)))
    }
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
    # NOTE: the calculated property must keep the literal $_ - build it in a single-quoted
    # string so the double-quoted prefix cannot expand $_ to an empty value (v1.2.0 bug:
    # every Get-EventsSafe query failed with a parse error and an empty error message).
    $cmd = "Get-WinEvent -FilterHashtable @{ LogName='$LogName'; $Extra } -MaxEvents $Max -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message, " + '@{n=''Xml'';e={$_.ToXml()}}'
    $sb = $null
    try { $sb = [scriptblock]::Create($cmd) }
    catch {
        $msg = [string]$_.Exception.Message
        if (-not $msg) { $msg = [string]$_ }
        if (-not $msg) { $msg = 'could not build event query' }
        return [pscustomobject]@{ Ok = $false; Output = @(); Error = ('invalid query: ' + $msg) }
    }
    $res = Invoke-Safe -TimeoutSec $TimeoutSec -Label $Label -Script $sb
    # "No events were found..." is not a failure: report it as a clean empty result.
    if ($res.Error -and ([string]$res.Error -match '(?i)No events were found|NoMatchingEventsFound')) {
        $res = [pscustomobject]@{ Ok = $res.Ok; Output = $res.Output; Error = '' }
    }
    if (-not $res.Ok -and -not ([string]$res.Error).Trim()) {
        $res = [pscustomobject]@{ Ok = $false; Output = @(); Error = 'unknown error (no message returned)' }
    }
    return $res
}

function Get-QueryErrorText {
    param($Res)
    $m = ''
    if ($Res) { $m = ([string]$Res.Error).Trim() }
    if (-not $m) { $m = 'unknown error (no message returned)' }
    return (Short $m 160)
}

$crashDefs = @(
    @{ Name = 'BugCheck (System 1001, WER-SystemErrorReporting)'; Extra = "Id=1001; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'Kernel-Power 41 (unexpected power loss / hard hang)'; Extra = "Id=41; ProviderName='Microsoft-Windows-Kernel-Power'; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'Unexpected Shutdown (6008)'; Extra = "Id=6008; StartTime=(Get-Date).AddDays(-30)" },
    @{ Name = 'WHEA-Logger hardware errors (1/17/18/19/20/46/47)'; Extra = "Id=1,17,18,19,20,46,47; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=(Get-Date).AddDays(-30)" }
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
    if (-not $r.Ok) { $bsodLines.Add(("   (query failed: {0})" -f (Get-QueryErrorText $r))) }
    elseif ($evs.Count -eq 0 -and $r.Error -match 'denied') { $bsodLines.Add(("   (note: {0})" -f (Short $r.Error 160))) }
    $isKp41 = ($cd.Extra -match "ProviderName='Microsoft-Windows-Kernel-Power'")
    $isWhea = ($cd.Extra -match "ProviderName='Microsoft-Windows-WHEA-Logger'")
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
        if ($isWhea) {
            $wd = Get-EventData $e.Xml
            if ($wd.Count -gt 0) {
                $parts = New-Object System.Collections.Generic.List[string]
                foreach ($k in @('ErrorSource', 'ErrorType', 'Severity', 'ApicId', 'MciStat', 'McaBank', 'MciAddress', 'PhysicalAddress', 'PrimaryFlag', 'Length')) {
                    if ($wd.ContainsKey($k) -and ([string]$wd[$k]).Trim() -ne '') { $parts.Add(('{0}={1}' -f $k, (Short $wd[$k] 40))) }
                }
                if ($parts.Count -eq 0) {
                    foreach ($k in @($wd.Keys | Sort-Object | Select-Object -First 6)) { $parts.Add(('{0}={1}' -f $k, (Short $wd[$k] 40))) }
                }
                $srcTxt = ''
                if ($wd.ContainsKey('ErrorSource')) {
                    $esMap = @{ '0' = 'Machine Check Exception'; '1' = 'Corrected Machine Check'; '2' = 'NMI'; '3' = 'PCI Express'; '4' = 'Generic'; '5' = 'INIT'; '6' = 'BOOT'; '7' = 'SCI Generic'; '8' = 'IPMI'; '9' = 'SEA'; '10' = 'SEI'; '11' = 'GSIV'; '12' = 'Platform Memory'; '13' = 'Device Driver' }
                    $esKey = ([string]$wd['ErrorSource']).Trim()
                    if ($esMap.ContainsKey($esKey)) { $srcTxt = '  (' + $esMap[$esKey] + ')' }
                }
                $bsodLines.Add(('        WHEA details: {0}{1}' -f ($parts -join '  '), $srcTxt))
            }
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
$listErr = $null
$miniDenied = $false
$miniExists = $false
# Standard users often cannot even see C:\Windows\Minidump, and Test-Path then returns
# $false as if the folder did not exist. Probe with .NET so access denied is reported as such.
try {
    $miniExists = [System.IO.Directory]::Exists($miniDir)
    if (-not $miniExists) {
        try { $null = [System.IO.Directory]::GetFileSystemEntries((Split-Path -Parent $miniDir)) } catch { }
        try {
            $null = (New-Object System.IO.DirectoryInfo($miniDir)).GetFileSystemInfos()
            $miniExists = $true
        } catch [System.UnauthorizedAccessException] { $miniDenied = $true
        } catch [System.Management.Automation.MethodInvocationException] {
            if ($_.Exception.InnerException -is [System.UnauthorizedAccessException]) { $miniDenied = $true }
        } catch { }
    }
} catch { }
if ($miniDenied) {
    $listErr = 'access denied'
    $bsodLines.Add(("   Access denied - the Minidump folder cannot be read{0}." -f $(if (-not $isAdmin) { ' as Standard User; re-run as Administrator to list minidumps' } else { '' })))
} elseif ($miniExists) {
    try { $minis = @(Get-ChildItem -LiteralPath $miniDir -Filter '*.dmp' -File -ErrorAction Stop | Sort-Object LastWriteTime -Descending) }
    catch {
        $listErr = $_.Exception.Message
        if ($listErr -match '(?i)denied') { $miniDenied = $true }
    }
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

$memDmp = Join-Path $winDir 'MEMORY.DMP'
$memDmpPresent = $false
$memDmpKnown = $true
try { $memDmpPresent = [System.IO.File]::Exists($memDmp) } catch { $memDmpKnown = $false }
if (-not $memDmpPresent -and -not $isAdmin) {
    # Standard users may not be able to stat C:\Windows\MEMORY.DMP; don't claim "not present".
    try {
        $null = (New-Object System.IO.FileInfo($memDmp)).Length
        $memDmpPresent = $true
    } catch [System.UnauthorizedAccessException] { $memDmpKnown = $false
    } catch [System.Management.Automation.MethodInvocationException] {
        if ($_.Exception.InnerException -is [System.UnauthorizedAccessException]) { $memDmpKnown = $false }
    } catch { }
}

# Cross-check dump filenames named in BugCheck 1001 messages against files on disk.
$bsodLines.Add('BugCheck dump cross-check (Event 1001 "dump was saved in" vs files in Minidump / MEMORY.DMP):')
if ($listErr) {
    if ($miniDenied) { $bsodLines.Add('   Skipped: minidump folder access denied (re-run as Administrator to cross-check dumps).') }
    else { $bsodLines.Add('   Skipped: minidump folder could not be listed.') }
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
            if ($key -eq 'memory.dmp') {
                if ($memDmpPresent) {
                    $refLines.Add(('   {0}  BugCheck {1}: {2} - present (full/kernel dump at {3})' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm, $memDmp))
                } elseif (-not $memDmpKnown) {
                    $refLines.Add(('   {0}  BugCheck {1}: {2} - could not verify {3} (access denied)' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm, $memDmp))
                } else {
                    $missing++
                    $refLines.Add(('   {0}  BugCheck {1}: {2} - MISSING ({3} not present; overwritten by a later dump or deleted)' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm, $memDmp))
                }
            } elseif ($onDisk.ContainsKey($key)) {
                $refLines.Add(('   {0}  BugCheck {1}: {2} - present on disk' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm))
            } else {
                $missing++
                $refLines.Add(('   {0}  BugCheck {1}: {2} - MISSING from {3} (deleted, moved, or overwritten)' -f (Fmt-Date $e.TimeCreated), (Val $code ''), $nm, $miniDir))
            }
        }
    }
    $unref = 0
    $oldUnref = 0
    foreach ($m in $minis) {
        if (-not $referenced.ContainsKey($m.Name.ToLowerInvariant())) {
            if ($m.LastWriteTime -ge $since30) {
                $unref++
                $refLines.Add(('   {0}  {1} - on disk but no matching BugCheck 1001 event in the last 30 days' -f $m.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $m.Name))
            } else {
                $oldUnref++
            }
        }
    }
    if ($oldUnref -gt 0) { $refLines.Add(('   ({0} older minidump file(s), more than 30 days old, have no matching recent BugCheck event - outside the 30-day window, not flagged)' -f $oldUnref)) }
    if ($refLines.Count -eq 0) { $bsodLines.Add('   No BugCheck dump references and no minidump files to compare.') }
    else { foreach ($l in $refLines) { $bsodLines.Add($l) } }
    if ($missing -gt 0) { Add-Flag 'WARN' ("{0} dump file(s) named by BugCheck events are missing from the Minidump folder" -f $missing) }
    if ($unref -gt 0) { Add-Flag 'INFO' ("{0} minidump file(s) on disk have no matching BugCheck 1001 event in the last 30 days" -f $unref) }
}
$bsodLines.Add('')

if ($memDmpPresent) {
    try {
        $md = Get-Item -LiteralPath $memDmp -ErrorAction Stop
        $bsodLines.Add(('MEMORY.DMP: present  {0}  {1}' -f $md.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), (Fmt-GB $md.Length)))
    } catch { $bsodLines.Add('MEMORY.DMP: present (details not readable)') }
} elseif (-not $memDmpKnown) {
    $bsodLines.Add('MEMORY.DMP: unknown (access denied - re-run as Administrator)')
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
    if (-not $r.Ok) { $evtLines.Add(("   (query failed: {0})" -f (Get-QueryErrorText $r))) }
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
    1 = 'Not configured correctly'; 2 = 'Windows cannot load the driver'; 3 = 'Driver corrupted or low memory';
    4 = 'Device not working properly (driver or registry problem)'; 5 = 'Driver needs a resource Windows cannot manage';
    6 = 'Boot configuration conflict with another device'; 7 = 'Cannot filter'; 8 = 'Driver loader missing';
    9 = 'Firmware reported resources incorrectly'; 10 = 'Device cannot start';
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
    51 = 'Waiting on another device'; 52 = 'Driver signature cannot be verified'; 53 = 'Reserved for debugger'; 54 = 'Device reset'; 55 = 'Device is in a fault state'; 56 = 'Windows is still setting up class configuration (driver/class setup incomplete)'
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


# Parses powercfg /getactivescheme output, e.g. "Power Scheme GUID: 381b4222-... (Balanced)".
function ConvertFrom-PowerSchemeText {
    param([string]$Text)
    $guid = ''; $name = ''; $kind = ''
    $t = ([string]$Text -replace '\s+', ' ').Trim()
    $gm = [regex]::Match($t, '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
    if ($gm.Success) { $guid = $gm.Value.ToLowerInvariant() }
    $nm = [regex]::Match($t, '\(([^()]*)\)\s*$')
    if ($nm.Success) { $name = $nm.Groups[1].Value.Trim() }
    $planMap = @{ 'a1841308-3541-4fab-bc81-f71556f20b4a' = 'Power saver'; '381b4222-f694-41f0-9685-ff5bb260df2e' = 'Balanced'; '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' = 'High performance'; 'e9a42b02-d5df-448d-aa00-03f14749eb61' = 'Ultimate' }
    if ($planMap.ContainsKey($guid)) { $kind = $planMap[$guid] }
    $display = ''
    if ($name) { $display = $name; if ($guid) { $display = '{0} ({1})' -f $name, $guid } }
    elseif ($kind) { $display = '{0} ({1})' -f $kind, $guid }
    elseif ($guid) { $display = $guid }
    elseif ($t) { $display = $t }
    return [pscustomobject]@{ Guid = $guid; Name = $name; Kind = $kind; Display = $display; Raw = $t }
}

# Returns the text of a powercfg /getactivescheme result, checking stderr too.
function Get-PowerSchemeResultText {
    param($Res)
    if (-not $Res) { return '' }
    if ($Res.Ok -and ([string]$Res.Text).Trim()) { return [string]$Res.Text }
    if ($Res.Ok -and ([string]$Res.Error) -match '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}') { return [string]$Res.Error }
    return ''
}

# ---------------------------------------------------------- processes -------
Write-Host '   - Processes / resource usage'
$procLines = New-Object System.Collections.Generic.List[string]
$perfLines = New-Object System.Collections.Generic.List[string]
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

# ---- v1.3.0 helpers -----------------------------------------------------------
function Get-AppGroupName {
    param([string]$Name)
    $n = ([string]$Name).Trim() -replace '#\d+$', ''
    $l = $n.ToLowerInvariant()
    if ($l -eq 'msedge' -or $l -eq 'msedgewebview2') { return 'msedge' }
    if ($l -eq 'teams' -or $l -eq 'ms-teams') { return 'Teams' }
    if ($l -eq 'outlook' -or $l -eq 'olk') { return 'OUTLOOK' }
    if ($l -eq 'chrome') { return 'chrome' }
    if ($l -eq 'firefox') { return 'firefox' }
    if ($l -eq 'code') { return 'Code' }
    return $n
}

function Get-ProcSnapshot {
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $cpu = $null
        try { if ($null -ne $p.CPU) { $cpu = [double]$p.CPU } } catch { }
        $threads = $null
        try { $threads = $p.Threads.Count } catch { }
        $list.Add([pscustomobject]@{
            Id = $p.Id; Name = [string]$p.ProcessName; CPU = $cpu
            WS = [double]$p.WorkingSet64; Priv = [double]$p.PrivateMemorySize64
            Handles = [int]$p.HandleCount; Threads = $threads
        })
    }
    return $list
}

# Groups snapshot B by app name and computes live CPU % from the delta to snapshot A.
function Get-AppGroups {
    param($SnapA, $SnapB, [double]$ElapsedSec, [int]$Logical)
    if ($Logical -lt 1) { $Logical = 1 }
    if ($ElapsedSec -le 0) { $ElapsedSec = 1 }
    $cpuA = @{}
    foreach ($a in @($SnapA)) { if ($a -and $null -ne $a.CPU) { $cpuA[[int]$a.Id] = [double]$a.CPU } }
    $groups = @{}
    foreach ($b in @($SnapB)) {
        if (-not $b) { continue }
        $g = Get-AppGroupName $b.Name
        $key = $g.ToLowerInvariant()
        if (-not $groups.ContainsKey($key)) {
            $groups[$key] = [pscustomobject]@{ App = $g; Procs = 0; PrivMB = 0.0; WSMB = 0.0; Handles = 0; CpuPct = 0.0; CpuKnown = $false }
        }
        $o = $groups[$key]
        $o.Procs++
        $o.PrivMB += $b.Priv / 1MB
        $o.WSMB += $b.WS / 1MB
        $o.Handles += $b.Handles
        if ($null -ne $b.CPU -and $cpuA.ContainsKey([int]$b.Id)) {
            $delta = [double]$b.CPU - [double]$cpuA[[int]$b.Id]
            if ($delta -ge 0) {
                $pct = $delta / $ElapsedSec / $Logical * 100
                if ($pct -gt 100) { $pct = 100 }
                $o.CpuPct += $pct
                $o.CpuKnown = $true
            }
        }
    }
    return @($groups.Values)
}

function Get-StartupApprovedState {
    param($Bytes)
    if ($null -eq $Bytes) { return 'enabled' }
    try {
        $arr = @($Bytes)
        if ($arr.Count -eq 0) { return 'enabled' }
        $first = [int]$arr[0]
        if ($first -eq 2 -or $first -eq 6) { return 'enabled' }
        if ($first -eq 3 -or $first -eq 7) { return 'disabled' }
        return 'unknown'
    } catch { return 'unknown' }
}

# Returns the disk media kind ('HDD', 'SSD' or 'unknown') for a physical disk index.
function Get-DiskMediaKind {
    param($Index, $PhysDisks, $DiskDrives)
    $idx = [string]$Index
    foreach ($p in @($PhysDisks)) {
        if ($p -and ([string]$p.DeviceId) -eq $idx) {
            $m = [string]$p.MediaType
            if ($m -eq 'HDD' -or $m -eq '3') { return 'HDD' }
            if ($m -eq 'SSD' -or $m -eq '4') { return 'SSD' }
            if ([string]$p.BusType -match '(?i)NVMe' -or [string]$p.BusType -eq '17') { return 'SSD' }
        }
    }
    foreach ($d in @($DiskDrives)) {
        if ($d -and ([string]$d.Index) -eq $idx) {
            $m = [string]$d.MediaType
            if ($m -match '(?i)SSD|Solid') { return 'SSD' }
            if ($m -match '(?i)Fixed hard disk') { return 'HDD' }
        }
    }
    return 'unknown'
}

function Get-QueueThreshold {
    param([string]$Media)
    if ($Media -eq 'HDD') { return 4 }
    return 8
}
function Get-LatencyThresholdMs {
    param([string]$Media)
    if ($Media -eq 'HDD') { return 100 }
    return 50
}

# ---- 2.0 shared ~1 s sampling window ------------------------------------------
$diskDriveList = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)
$logicalCpu = 1
try { $logicalCpu = [int][Environment]::ProcessorCount } catch { }
$snapA = $null; $snapB = $null; $elapsedSample = 1.0; $sampleOk = $false
try { $snapA = Get-ProcSnapshot } catch { }
$swSample = [Diagnostics.Stopwatch]::StartNew()
$perfScript = {
    $res = [ordered]@{}
    try { $res.Disk = @(Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -ErrorAction Stop | Select-Object Name, PercentDiskTime, PercentIdleTime, CurrentDiskQueueLength, AvgDiskQueueLength, AvgDiskSecPerRead, AvgDiskSecPerWrite, DiskBytesPersec) } catch { $res.DiskErr = $_.Exception.Message }
    try { $res.Proc = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop | Select-Object Name, IDProcess, IODataBytesPersec) } catch { $res.ProcErr = $_.Exception.Message }
    try { $res.Mem = @(Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop | Select-Object CommittedBytes, CommitLimit, AvailableMBytes, PagesPersec, PageReadsPersec, PoolNonpagedBytes, PoolPagedBytes, CacheBytes) } catch { $res.MemErr = $_.Exception.Message }
    try { $res.CpuInfo = @(Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation -ErrorAction Stop | Where-Object { $_.Name -eq '_Total' -or $_.Name -eq '0,_Total' } | Select-Object Name, PercentProcessorPerformance, ProcessorFrequency, PercentofMaximumFrequency, PercentProcessorUtility) } catch { $res.CpuErr = $_.Exception.Message }
    [pscustomobject]$res
}
# No WMI perf-counter warm-up inside this window: in a live PS 5.1 run the warm-up timed out after 6 s
# and stretched the 1 s CPU sample to 7.1 s. PerfFormattedData values are current values, so the single
# read right after snapshot B is enough.
Start-Sleep -Milliseconds 1000
try { $snapB = Get-ProcSnapshot } catch { }
$swSample.Stop()
$elapsedSample = $swSample.Elapsed.TotalSeconds
$perfRes = Invoke-Safe -TimeoutSec 6 -Label 'Performance counters' -Script $perfScript
$perf = $null
if ($perfRes.Ok -and $perfRes.Output.Count -gt 0) { $perf = $perfRes.Output[0] }
if ($snapA -and $snapB -and @($snapB).Count -gt 0) { $sampleOk = $true }
if (-not $snapB -or @($snapB).Count -eq 0) { $snapB = $procs | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Name = [string]$_.ProcessName; CPU = $null; WS = [double]$_.WorkingSet64; Priv = [double]$_.PrivateMemorySize64; Handles = [int]$_.HandleCount; Threads = $null } } }

# ---- 2.1 grouped app tables -----------------------------------------------------
$appGroups = @()
try { $appGroups = @(Get-AppGroups -SnapA $snapA -SnapB $snapB -ElapsedSec $elapsedSample -Logical $logicalCpu) } catch { Add-Note ("Grouped process summary failed: {0}" -f (Short $_.Exception.Message 120)) }
$totalRamBytes = 0
if ($cs) { try { $totalRamBytes = [double]$cs.TotalPhysicalMemory } catch { } }

if ($sampleOk -and $appGroups.Count -gt 0) {
    $procLines.Add(('Top 12 apps by memory (grouped by process name, {0:N1} s live CPU sample):' -f $elapsedSample))
    $procLines.Add(('   {0,-32} {1,6} {2,12} {3,15} {4,9} {5,13}' -f 'App', 'Procs', 'Private MB', 'WorkingSet MB', 'Handles', 'CPU % (live)'))
    foreach ($g in ($appGroups | Sort-Object PrivMB -Descending | Select-Object -First 12)) {
        $procLines.Add(('   {0,-32} {1,6} {2,12:N0} {3,15:N0} {4,9:N0} {5,13:N1}' -f (Short $g.App 32), $g.Procs, $g.PrivMB, $g.WSMB, $g.Handles, $g.CpuPct))
    }
    $procLines.Add('')
    $procLines.Add(('Top 10 apps by live CPU % ({0:N1} s sample):' -f $elapsedSample))
    $procLines.Add(('   {0,-32} {1,6} {2,13} {3,12}' -f 'App', 'Procs', 'CPU % (live)', 'Private MB'))
    $cpuTop = @($appGroups | Where-Object { $_.App -notmatch '^(Idle|_Total)$' } | Sort-Object CpuPct -Descending | Select-Object -First 10)
    foreach ($g in $cpuTop) {
        $procLines.Add(('   {0,-32} {1,6} {2,13:N1} {3,12:N0}' -f (Short $g.App 32), $g.Procs, $g.CpuPct, $g.PrivMB))
    }
    $idleG = @($appGroups | Where-Object { $_.App -eq 'Idle' }) | Select-Object -First 1
    $sysG = @($appGroups | Where-Object { $_.App -eq 'System' }) | Select-Object -First 1
    $mcG = @($appGroups | Where-Object { $_.App -eq 'Memory Compression' }) | Select-Object -First 1
    $idleTxt = 'n/a'; if ($idleG -and $idleG.CpuKnown) { $idleTxt = '{0:N1}%' -f $idleG.CpuPct }
    $sysTxt = 'n/a'; if ($sysG -and $sysG.CpuKnown) { $sysTxt = '{0:N1}%' -f $sysG.CpuPct }
    $mcTxt = 'n/a'; if ($mcG) { $mcTxt = '{0:N0} MB' -f $mcG.WSMB }
    $procLines.Add(('System / Idle / Memory Compression: Idle CPU {0} ; System {1} ; Memory Compression {2}' -f $idleTxt, $sysTxt, $mcTxt))

    # flags: one app group memory / CPU share, memory compression
    foreach ($g in $appGroups) {
        if ($totalRamBytes -gt 0 -and $g.App -notmatch '^(Idle|System|Memory Compression)$') {
            $share = 100 * ($g.PrivMB * 1MB) / $totalRamBytes
            if ($share -ge 40) { Add-Flag 'INFO' ("App '{0}' uses {1:N0}% of total RAM (private bytes, {2} process(es))" -f $g.App, $share, $g.Procs) }
        }
        if ($g.CpuPct -ge 50 -and $g.App -notmatch '^(Idle|System|_Total)$') {
            Add-Flag 'INFO' ("App '{0}' used {1:N0}% CPU during the live sample" -f $g.App, $g.CpuPct)
        }
    }
    if ($mcG -and $totalRamBytes -gt 0) {
        $mcBytes = $mcG.WSMB * 1MB
        if ($mcBytes -ge 1.5GB -or ($mcBytes / $totalRamBytes) -ge 0.10) {
            Add-Flag 'INFO' ("Memory Compression is using {0:N0} MB ({1:N0}% of RAM) - sign of memory pressure" -f $mcG.WSMB, (100 * $mcBytes / $totalRamBytes))
        }
    }
} else {
    $procLines.Add('Top 10 by RAM (Working Set) (cumulative CPU seconds - live sample unavailable):')
    $procLines.Add(('   {0,-32} {1,7} {2,10} {3,10}' -f 'Process', 'PID', 'RAM MB', 'CPU sec'))
    foreach ($p in ($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First 10)) {
        $cpuSec = ''
        try { if ($null -ne $p.CPU) { $cpuSec = '{0:N0}' -f $p.CPU } } catch { }
        $procLines.Add(('   {0,-32} {1,7} {2,10:N0} {3,10}' -f (Short $p.ProcessName 32), $p.Id, ($p.WorkingSet64 / 1MB), $cpuSec))
    }
    $procLines.Add('')
    $procLines.Add('Top 10 by cumulative CPU time (cumulative CPU seconds - live sample unavailable):')
    $procLines.Add(('   {0,-32} {1,7} {2,10} {3,10}' -f 'Process', 'PID', 'CPU sec', 'RAM MB'))
    foreach ($p in ($procs | Where-Object { $null -ne $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 10)) {
        $procLines.Add(('   {0,-32} {1,7} {2,10:N0} {3,10:N0}' -f (Short $p.ProcessName 32), $p.Id, $p.CPU, ($p.WorkingSet64 / 1MB)))
    }
}

# ------------------------------------------------ performance / slow-PC -----
Write-Host '   - Performance / slow-PC checks'

# ---- 2.2 disk activity ----------------------------------------------------------
$physDisks = @()
if ($pdRes -and $pdRes.Ok) { $physDisks = @($pdRes.Output | Where-Object { $_ }) }
$topIoName = ''
$perfLines.Add('Disk activity (physical disks, ~1 s sample):')
$diskPerf = @()
if ($perf -and $perf.Disk) { $diskPerf = @($perf.Disk | Where-Object { $_ }) }
if ($diskPerf.Count -gt 0) {
    $perfLines.Add(('   {0,-12} {1,8} {2,10} {3,15} {4,9} {5,9} {6,8}   {7}' -f 'Disk', 'Active%', '%DiskTime', 'Queue(cur/avg)', 'Read ms', 'Write ms', 'MB/s', 'Media'))
    foreach ($d in ($diskPerf | Sort-Object { if ($_.Name -eq '_Total') { 'zzz' } else { [string]$_.Name } })) {
        $diskIdx = $null
        if ([string]$d.Name -match '^(\d+)') { $diskIdx = $Matches[1] }
        $media = 'n/a'
        if ($null -ne $diskIdx) { $media = Get-DiskMediaKind -Index $diskIdx -PhysDisks $physDisks -DiskDrives $diskDriveList }
        $isUsbDisk = $false
        foreach ($p in $physDisks) { if ($p -and ([string]$p.DeviceId) -eq ([string]$diskIdx) -and ([string]$p.BusType -match '(?i)USB' -or [string]$p.BusType -eq '7')) { $isUsbDisk = $true } }
        $active = $null
        try { if ($null -ne $d.PercentIdleTime) { $active = 100 - [double]$d.PercentIdleTime; if ($active -lt 0) { $active = 0 } } } catch { }
        $dt = $null; try { $dt = [double]$d.PercentDiskTime } catch { }
        $dtTxt = 'n/a'; if ($null -ne $dt) { if ($dt -gt 100) { $dtTxt = '>100' } else { $dtTxt = '{0:N1}' -f $dt } }
        $rMs = $null; $wMs = $null
        try { $rMs = [double]$d.AvgDiskSecPerRead * 1000 } catch { }
        try { $wMs = [double]$d.AvgDiskSecPerWrite * 1000 } catch { }
        $mbs = $null; try { $mbs = [double]$d.DiskBytesPersec / 1MB } catch { }
        $qTxt = '{0} / {1:N1}' -f (Val $d.CurrentDiskQueueLength), [double]$d.AvgDiskQueueLength
        $perfLines.Add(('   {0,-12} {1,8} {2,10} {3,15} {4,9} {5,9} {6,8}   {7}' -f (Short $d.Name 12), $(if ($null -ne $active) { '{0:N1}' -f $active } else { 'n/a' }), $dtTxt, $qTxt, $(if ($null -ne $rMs) { '{0:N1}' -f $rMs } else { 'n/a' }), $(if ($null -ne $wMs) { '{0:N1}' -f $wMs } else { 'n/a' }), $(if ($null -ne $mbs) { '{0:N1}' -f $mbs } else { 'n/a' }), $media))
        if ([string]$d.Name -ne '_Total' -and -not $isUsbDisk) {
            if (($null -ne $active -and $active -ge 90) -or ($null -ne $dt -and $dt -ge 90)) {
                $script:DiskBusy = [string]$d.Name
            }
            try {
                $q = [double]$d.CurrentDiskQueueLength
                if ($q -ge (Get-QueueThreshold $media)) { Add-Flag 'WARN' ("Disk {0} queue length {1} (threshold {2} for {3}) - disk is backed up" -f $d.Name, $q, (Get-QueueThreshold $media), $media) }
            } catch { }
            $latMax = Get-LatencyThresholdMs $media
            if (($null -ne $rMs -and $rMs -ge $latMax) -or ($null -ne $wMs -and $wMs -ge $latMax)) {
                Add-Flag 'WARN' ("Disk {0} latency high (read {1:N0} ms, write {2:N0} ms; threshold {3} ms for {4})" -f $d.Name, $rMs, $wMs, $latMax, $media)
            }
        }
    }
} else {
    $why = ''
    if ($perf -and $perf.DiskErr) { $why = [string]$perf.DiskErr } elseif (-not $perfRes.Ok) { $why = [string]$perfRes.Error }
    if (-not $why.Trim()) { $why = 'no data returned' }
    $perfLines.Add(('   Disk performance counters unavailable ({0}) - perf counters may be disabled/corrupted (lodctr /R rebuilds them)' -f (Short $why 140)))
}

$procIo = @()
if ($perf -and $perf.Proc) { $procIo = @($perf.Proc | Where-Object { $_ -and $_.Name -ne '_Total' -and $_.Name -ne 'Idle' }) }
$perfLines.Add('Top 8 processes by I/O rate (incl. non-disk I/O):')
if ($procIo.Count -gt 0) {
    $ioGroups = @{}
    foreach ($p in $procIo) {
        $n = ([string]$p.Name) -replace '#\d+$', ''
        $k = $n.ToLowerInvariant()
        if (-not $ioGroups.ContainsKey($k)) { $ioGroups[$k] = [pscustomobject]@{ Name = $n; Bps = 0.0 } }
        try { $ioGroups[$k].Bps += [double]$p.IODataBytesPersec } catch { }
    }
    $ioTop = @($ioGroups.Values | Sort-Object Bps -Descending | Select-Object -First 8)
    foreach ($g in $ioTop) { $perfLines.Add(('   {0,-24} {1,8:N1} MB/s' -f (Short $g.Name 24), ($g.Bps / 1MB))) }
    if ($ioTop.Count -gt 0 -and $ioTop[0].Bps -gt 0) { $topIoName = $ioTop[0].Name }
} else {
    $perfLines.Add('   Process I/O counters unavailable.')
}
if ($script:DiskBusy) {
    $extra = ''
    if ($topIoName) { $extra = " - top I/O process: $topIoName" }
    Add-Flag 'WARN' ("Disk {0} was 90%+ busy during the sample{1}" -f $script:DiskBusy, $extra)
}
$perfLines.Add('')

# ---- 2.6 memory commit, paging, pools, handles --------------------------------
$perfLines.Add('Memory commit / paging / kernel pools:')
$memPerf = $null
if ($perf -and $perf.Mem) { $memPerf = @($perf.Mem | Where-Object { $_ }) | Select-Object -First 1 }
if ($memPerf) {
    $commitPct = $null
    try { if ([double]$memPerf.CommitLimit -gt 0) { $commitPct = [math]::Round(100 * [double]$memPerf.CommittedBytes / [double]$memPerf.CommitLimit, 1) } } catch { }
    $perfLines.Add(('   Committed           : {0} of {1} ({2}%)' -f (Fmt-GB $memPerf.CommittedBytes), (Fmt-GB $memPerf.CommitLimit), (Val $commitPct)))
    $perfLines.Add(('   Available RAM       : {0} MB' -f (Val $memPerf.AvailableMBytes)))
    $perfLines.Add(('   Pages/sec           : {0}  (hard page reads/sec {1})' -f (Val $memPerf.PagesPersec), (Val $memPerf.PageReadsPersec)))
    $npMB = $null; $pMB = $null
    try { $npMB = [double]$memPerf.PoolNonpagedBytes / 1MB } catch { }
    try { $pMB = [double]$memPerf.PoolPagedBytes / 1MB } catch { }
    $perfLines.Add(('   Kernel pools        : non-paged {0} MB, paged {1} MB' -f $(if ($null -ne $npMB) { '{0:N0}' -f $npMB } else { 'n/a' }), $(if ($null -ne $pMB) { '{0:N0}' -f $pMB } else { 'n/a' })))
    if ($null -ne $commitPct -and $commitPct -ge 90) { Add-Flag 'WARN' ("Commit charge is {0}% of the commit limit - memory is overcommitted" -f $commitPct) }
    try {
        $avail = [double]$memPerf.AvailableMBytes
        $totalMB = $totalRamBytes / 1MB
        if ($avail -lt 512 -or ($totalMB -gt 0 -and $avail -lt 0.10 * $totalMB)) { Add-Flag 'WARN' ("Only {0:N0} MB of RAM is available - low available memory" -f $avail) }
    } catch { }
    try {
        $pps = [double]$memPerf.PagesPersec
        if ($pps -ge 1000) { Add-Flag 'WARN' ("Paging rate {0:N0} pages/sec during the sample" -f $pps) }
        elseif ($pps -ge 500) { Add-Flag 'INFO' ("Paging rate {0:N0} pages/sec during the sample" -f $pps) }
    } catch { }
    if ($null -ne $npMB) {
        if ($npMB -ge 1024) { Add-Flag 'WARN' ("Non-paged kernel pool is {0:N0} MB - possible driver leak" -f $npMB) }
        elseif ($npMB -ge 500) { Add-Flag 'INFO' ("Non-paged kernel pool is {0:N0} MB" -f $npMB) }
    }
} else {
    $why = ''
    if ($perf -and $perf.MemErr) { $why = [string]$perf.MemErr } elseif (-not $perfRes.Ok) { $why = [string]$perfRes.Error }
    if (-not $why.Trim()) { $why = 'no data returned' }
    $perfLines.Add(('   Unavailable ({0})' -f (Short $why 140)))
}
$snapList = @($snapB | Where-Object { $_ })
$totalHandles = 0
foreach ($p in $snapList) { $totalHandles += [int]$p.Handles }
$perfLines.Add(('   Total process handles: {0:N0}' -f $totalHandles))
$perfLines.Add('   Top 5 processes by handle count:')
foreach ($p in ($snapList | Sort-Object Handles -Descending | Select-Object -First 5)) {
    $perfLines.Add(('      {0,-32} PID {1,-7} {2,9:N0}' -f (Short $p.Name 32), $p.Id, $p.Handles))
}
$threadList = @($snapList | Where-Object { $null -ne $_.Threads })
if ($threadList.Count -gt 0) {
    $perfLines.Add(('   Top 3 processes by thread count: ' + ((@($threadList | Sort-Object Threads -Descending | Select-Object -First 3) | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Threads }) -join ', ')))
}
foreach ($p in $snapList) {
    if ($p.Handles -ge 25000) { Add-Flag 'WARN' ("Process {0} (PID {1}) has {2:N0} handles - possible handle leak" -f $p.Name, $p.Id, $p.Handles) }
    elseif ($p.Handles -ge 15000) { Add-Flag 'INFO' ("Process {0} (PID {1}) has {2:N0} handles" -f $p.Name, $p.Id, $p.Handles) }
}
$perfLines.Add('')

# ---- 2.5 CPU clock / throttling / power source --------------------------------
$perfLines.Add('CPU performance / throttling:')
$cpuInfo = $null
if ($perf -and $perf.CpuInfo) {
    $cpuInfo = @($perf.CpuInfo | Where-Object { $_ -and $_.Name -eq '_Total' }) | Select-Object -First 1
    if (-not $cpuInfo) { $cpuInfo = @($perf.CpuInfo | Where-Object { $_ }) | Select-Object -First 1 }
}
$pctPerf = $null; $nomMHz = $null; $effMHz = $null; $pctMax = $null
if ($cpuInfo) {
    try { $pctPerf = [double]$cpuInfo.PercentProcessorPerformance } catch { }
    try { $nomMHz = [double]$cpuInfo.ProcessorFrequency } catch { }
    try { $pctMax = [double]$cpuInfo.PercentofMaximumFrequency } catch { }
    if ($null -ne $pctPerf -and $null -ne $nomMHz -and $nomMHz -gt 0) { $effMHz = $nomMHz * $pctPerf / 100 }
}
$maxClock = $null
try { $maxClock = ($cpu | Measure-Object -Property MaxClockSpeed -Maximum).Maximum } catch { }
$perfLines.Add(('   Nominal frequency      : {0} MHz   (Win32 max clock {1} MHz)' -f $(if ($nomMHz) { '{0:N0}' -f $nomMHz } else { 'n/a' }), (Val $maxClock)))
if ($null -ne $pctPerf) {
    $perfLines.Add(('   Current performance    : {0:N0}% of nominal  (~{1} MHz effective), {2}% of maximum' -f $pctPerf, $(if ($null -ne $effMHz) { '{0:N0}' -f $effMHz } else { 'n/a' }), (Val $pctMax)))
} else {
    $curClock = $null
    try { $curClock = ($cpu | Select-Object -First 1).CurrentClockSpeed } catch { }
    $perfLines.Add(('   Current performance    : counters unavailable; Win32 current clock {0} MHz (often reports base/max, not real throttling)' -f (Val $curClock)))
}
$perfLines.Add(('   CPU load (snapshot)    : {0}%' -f (Val $cpuLoad)))

$powerSrc = 'Unknown'
try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $pls = [string][System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus
    if ($pls -eq 'Online') { $powerSrc = 'AC' } elseif ($pls -eq 'Offline') { $powerSrc = 'Battery' }
} catch { }
if ($powerSrc -eq 'Unknown') {
    try {
        $bats = @(Get-CimInstance Win32_Battery -ErrorAction Stop)
        if ($bats.Count -eq 0) { $powerSrc = 'AC' }
        elseif ([int]$bats[0].BatteryStatus -eq 1) { $powerSrc = 'Battery' }
        elseif ([int]$bats[0].BatteryStatus -eq 2) { $powerSrc = 'AC' }
    } catch { }
}
$planGuid = ''; $planKind = ''
$ppNow = Invoke-CmdSafe -Exe 'powercfg.exe' -Arguments '/getactivescheme' -TimeoutSec 8 -Label 'powercfg /getactivescheme'
$script:PowerSchemeRes = $ppNow
$planInfo = ConvertFrom-PowerSchemeText (Get-PowerSchemeResultText $ppNow)
$planGuid = $planInfo.Guid
$planKind = $planInfo.Kind
if (-not $planKind -and $planInfo.Name -match '(?i)^power saver$') { $planKind = 'Power saver' }
$planDisplay = $planInfo.Display
if (-not $planDisplay) {
    $whyPlan = [string]$ppNow.Error
    if (-not $whyPlan.Trim()) { $whyPlan = 'no output from powercfg' }
    $planDisplay = 'unavailable ({0})' -f (Short $whyPlan 80)
}
$perfLines.Add(('   Power source           : {0}     Active plan: {1}' -f $powerSrc, $planDisplay))

$thermalC = $null
if ($isAdmin) {
    $thRes = Invoke-Safe -TimeoutSec 5 -Label 'ACPI thermal zone' -Script {
        Get-CimInstance -Namespace 'root\wmi' -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Select-Object InstanceName, CurrentTemperature
    }
    if ($thRes.Ok) {
        $temps = @()
        foreach ($z in @($thRes.Output | Where-Object { $_ })) {
            try {
                $c = [double]$z.CurrentTemperature / 10 - 273.15
                if ($c -gt 0 -and $c -lt 125) { $temps += $c }
            } catch { }
        }
        if ($temps.Count -gt 0) { $thermalC = ($temps | Measure-Object -Maximum).Maximum }
    }
}
if ($null -ne $thermalC) { $perfLines.Add(('   ACPI thermal zone      : {0:N1} C' -f $thermalC)) }
else { $perfLines.Add(('   ACPI thermal zone      : not reported{0}' -f $(if (-not $isAdmin) { ' (may require Administrator)' } else { '' }))) }

if ($null -ne $pctPerf -and $powerSrc -eq 'AC' -and $pctPerf -lt 50) { Add-Flag 'WARN' ("CPU performance is {0:N0}% of nominal while on AC - stuck low clock, PROCHOT throttling, or power/charger problem" -f $pctPerf) }
if ($null -ne $effMHz -and $powerSrc -eq 'AC' -and $effMHz -lt 800) { Add-Flag 'WARN' ("Effective CPU clock is about {0:N0} MHz while on AC" -f $effMHz) }
if ($powerSrc -eq 'Battery' -and $null -ne $pctPerf -and $pctPerf -lt 80) { Add-Flag 'INFO' ("Running on battery with CPU performance {0:N0}% of nominal - battery throttling is expected" -f $pctPerf) }
if ($planKind -eq 'Power saver') {
    if ($powerSrc -eq 'AC' -and $null -ne $pctPerf -and $pctPerf -lt 50) { Add-Flag 'WARN' 'Power saver plan is active and CPU performance is below 50% on AC' }
    else { Add-Flag 'INFO' 'Active power plan is Power saver' }
}
if ($null -ne $thermalC) {
    if ($thermalC -ge 95) { Add-Flag 'WARN' ("ACPI thermal zone {0:N0} C - thermal throttling likely" -f $thermalC) }
    elseif ($thermalC -ge 85) { Add-Flag 'INFO' ("ACPI thermal zone {0:N0} C" -f $thermalC) }
}
$perfLines.Add('')

# ---- 2.3 startup items ----------------------------------------------------------
$startupScript = {
    $items = New-Object System.Collections.Generic.List[object]
    $notes = New-Object System.Collections.Generic.List[string]
    function Read-Approved {
        param([string]$Path)
        $h = @{}
        try {
            $k = Get-Item -LiteralPath $Path -ErrorAction Stop
            foreach ($vn in @($k.GetValueNames())) {
                if ($vn) { $h[$vn.ToLowerInvariant()] = $k.GetValue($vn) }
            }
        } catch { }
        return $h
    }
    function Approved-State {
        param($Map, [string]$Name)
        if ($null -eq $Map -or -not $Name) { return 'enabled' }
        $key = $Name.ToLowerInvariant()
        if (-not $Map.ContainsKey($key)) { return 'enabled' }
        try {
            $arr = @($Map[$key])
            if ($arr.Count -eq 0) { return 'enabled' }
            $first = [int]$arr[0]
            if ($first -eq 2 -or $first -eq 6) { return 'enabled' }
            if ($first -eq 3 -or $first -eq 7) { return 'disabled' }
            return 'unknown'
        } catch { return 'unknown' }
    }
    function Add-RunKey {
        param([string]$Path, [string]$ApprovedPath, [string]$Source)
        if (-not (Test-Path -LiteralPath $Path)) { return }
        $approved = @{}
        if ($ApprovedPath) { $approved = Read-Approved $ApprovedPath }
        try {
            $k = Get-Item -LiteralPath $Path -ErrorAction Stop
            foreach ($vn in @($k.GetValueNames())) {
                if (-not $vn) { continue }
                $val = ''
                try { $val = [string]$k.GetValue($vn) } catch { }
                $items.Add([pscustomobject]@{ Name = $vn; Command = $val; Source = $Source; State = (Approved-State $approved $vn) })
            }
        } catch { }
    }
    function Add-StartupFolder {
        param([string]$Dir, [string]$ApprovedPath, [string]$Source)
        if (-not $Dir -or -not (Test-Path -LiteralPath $Dir)) { return }
        $approved = @{}
        if ($ApprovedPath) { $approved = Read-Approved $ApprovedPath }
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop)) {
                if ($f.PSIsContainer -or $f.Name -ieq 'desktop.ini') { continue }
                $items.Add([pscustomobject]@{ Name = $f.Name; Command = $f.FullName; Source = $Source; State = (Approved-State $approved $f.Name) })
            }
        } catch { }
    }
    $sa = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    Add-RunKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' ('HKLM:\' + $sa + '\Run') 'HKLM Run'
    Add-RunKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' ('HKLM:\' + $sa + '\RunOnce') 'HKLM RunOnce'
    Add-RunKey 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' ('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run') 'HKLM Run (32-bit)'
    Add-RunKey 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce' ('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\RunOnce') 'HKLM RunOnce (32-bit)'
    Add-RunKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run' '' 'HKLM Policy Run'
    Add-RunKey 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' ('HKCU:\' + $sa + '\Run') 'HKCU Run'
    Add-RunKey 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' ('HKCU:\' + $sa + '\RunOnce') 'HKCU RunOnce'
    $userStartup = ''
    try { $userStartup = [Environment]::GetFolderPath('Startup') } catch { }
    $commonStartup = ''
    try { $commonStartup = [Environment]::GetFolderPath('CommonStartup') } catch { }
    Add-StartupFolder $userStartup ('HKCU:\' + $sa + '\StartupFolder') 'User Startup folder'
    Add-StartupFolder $commonStartup ('HKLM:\' + $sa + '\StartupFolder') 'Common Startup folder'

    # Other logged-on user when elevated as a different account: read only if that hive is already loaded.
    try {
        $logged = [string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName
        if ($logged) {
            $loggedName = ($logged -split '\\')[-1]
            if ($loggedName -and ($loggedName -ine $env:USERNAME)) {
                $sid = ''
                foreach ($pl in @(Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue)) {
                    if ($pl.LocalPath -and ((Split-Path -Leaf $pl.LocalPath) -ieq $loggedName)) { $sid = [string]$pl.SID; break }
                }
                if ($sid -and (Test-Path -LiteralPath ('Registry::HKEY_USERS\' + $sid))) {
                    $base = 'Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion'
                    Add-RunKey ($base + '\Run') ($base + '\Explorer\StartupApproved\Run') ("Logged-on user Run ($loggedName)")
                    Add-RunKey ($base + '\RunOnce') ($base + '\Explorer\StartupApproved\RunOnce') ("Logged-on user RunOnce ($loggedName)")
                    $prof = ''
                    try { $prof = [string](Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid) -ErrorAction Stop).ProfileImagePath } catch { }
                    if ($prof) { Add-StartupFolder (Join-Path $prof 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') ($base + '\Explorer\StartupApproved\StartupFolder') ("Logged-on user Startup folder ($loggedName)") }
                } else {
                    $notes.Add(("Running as '{0}' but the logged-on user is '{1}' - that user's HKCU startup entries were not read (their registry hive is not loaded)." -f $env:USERNAME, $loggedName))
                }
            }
        }
    } catch { }
    [pscustomobject]@{ Items = $items.ToArray(); Notes = $notes.ToArray() }
}
$startupRes = Invoke-Safe -TimeoutSec 15 -Label 'Startup items' -Script $startupScript
$startupData = $null
if ($startupRes.Ok -and $startupRes.Output.Count -gt 0) { $startupData = $startupRes.Output[0] }
$enabledStartup = 0
$perfLines.Add('Startup items (Run keys and Startup folders; [disabled] = turned off in Task Manager):')
if ($startupData) {
    $sItems = @($startupData.Items | Where-Object { $_ })
    $enabledItems = @($sItems | Where-Object { $_.State -ne 'disabled' })
    $enabledStartup = $enabledItems.Count
    $perfLines.Add(('   Total: {0}   Enabled: {1}   Disabled: {2}' -f $sItems.Count, $enabledStartup, @($sItems | Where-Object { $_.State -eq 'disabled' }).Count))
    $sorted = @($sItems | Sort-Object @{ Expression = { if ($_.State -eq 'disabled') { 1 } else { 0 } } }, Source, Name)
    $shown = 0
    foreach ($s in $sorted) {
        if ($shown -ge 40) { $perfLines.Add(('   ... {0} more startup items not shown' -f ($sorted.Count - 40))); break }
        $tag = ''
        if ($s.State -eq 'disabled') { $tag = ' [disabled]' } elseif ($s.State -eq 'unknown') { $tag = ' [state unknown]' }
        $perfLines.Add(('   [{0}] {1}{2} : {3}' -f $s.Source, $s.Name, $tag, (Short $s.Command 110)))
        $shown++
    }
    foreach ($n in @($startupData.Notes)) { if ($n) { $perfLines.Add(('   Note: {0}' -f $n)) } }
    if ($enabledStartup -ge 12) { Add-Flag 'WARN' ("{0} enabled startup items - many startup apps can slow boot and logon" -f $enabledStartup) }
} else {
    $perfLines.Add(('   Unavailable ({0})' -f (Short $startupRes.Error 140)))
}
$perfLines.Add('')

# ---- 2.3b non-Microsoft scheduled tasks -----------------------------------------
$taskScript = {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
        if (-not $t) { continue }
        if ([string]$t.TaskPath -like '\Microsoft\*') { continue }
        if ([string]$t.State -eq 'Disabled') { continue }
        $exe = ''
        try { $exe = [string](@($t.Actions) | Select-Object -First 1).Execute } catch { }
        $out.Add([pscustomobject]@{ Path = ([string]$t.TaskPath + [string]$t.TaskName); State = [string]$t.State; Execute = $exe })
    }
    return $out.ToArray()
}
$taskRes = Invoke-Safe -TimeoutSec 20 -Label 'Scheduled tasks' -Script $taskScript
$perfLines.Add('Scheduled tasks (non-Microsoft, not disabled):')
if ($taskRes.Ok -and -not ([string]$taskRes.Error).Trim()) {
    $tasks = @($taskRes.Output | Where-Object { $_ } | Sort-Object Path)
    $perfLines.Add(('   Total: {0}' -f $tasks.Count))
    $i = 0
    foreach ($t in $tasks) {
        if ($i -ge 25) { $perfLines.Add(('   ... {0} more not shown' -f ($tasks.Count - 25))); break }
        $perfLines.Add(('   {0,-60} {1,-10} {2}' -f (Short $t.Path 60), $t.State, (Short $t.Execute 70)))
        $i++
    }
    if ($tasks.Count -ge 15) { Add-Flag 'INFO' ("{0} enabled non-Microsoft scheduled tasks" -f $tasks.Count) }
} elseif ([string]$taskRes.Error -match '(?i)timed out|timeout') {
    $perfLines.Add(('   Unavailable ({0})' -f (Short $taskRes.Error 140)))
} else {
    $sch = Invoke-CmdSafe -Exe 'schtasks.exe' -Arguments '/query /fo csv /nh' -TimeoutSec 20 -Label 'schtasks /query'
    if ($sch.Ok) {
        $names = @{}
        foreach ($ln in ($sch.Text -split "`r?`n")) {
            $cols = @($ln -split '","')
            if ($cols.Count -lt 3) { continue }
            $tn = $cols[0].Trim('"')
            $st = $cols[2].Trim('"')
            if ($tn -like '\Microsoft\*' -or $tn -eq 'TaskName') { continue }
            if ($st -match '(?i)disabled') { continue }
            $names[$tn] = $true
        }
        $perfLines.Add(('   Total (schtasks fallback, count only): {0}' -f $names.Count))
        if ($names.Count -ge 15) { Add-Flag 'INFO' ("{0} enabled non-Microsoft scheduled tasks" -f $names.Count) }
    } else {
        $perfLines.Add(('   Unavailable ({0})' -f (Short $taskRes.Error 140)))
    }
}
$perfLines.Add('')

# ---- 2.4 installed software -------------------------------------------------------
$swScript = {
    $list = New-Object System.Collections.Generic.List[object]
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($kp in $keys) {
        if (-not (Test-Path -LiteralPath $kp)) { continue }
        foreach ($sub in @(Get-ChildItem -LiteralPath $kp -ErrorAction SilentlyContinue)) {
            try {
                $p = Get-ItemProperty -LiteralPath $sub.PSPath -ErrorAction Stop
                $name = [string]$p.DisplayName
                if (-not $name.Trim()) { continue }
                if ($null -ne $p.SystemComponent -and [int]$p.SystemComponent -eq 1) { continue }
                if ([string]$p.ReleaseType -match '(?i)update|hotfix') { continue }
                if ($name -match '(?i)^(KB\d{6,}|Security Update|Update for|Hotfix)') { continue }
                $list.Add([pscustomobject]@{ Name = $name.Trim(); Publisher = [string]$p.Publisher; InstallDate = [string]$p.InstallDate })
            } catch { }
        }
    }
    return $list.ToArray()
}
$swRes = Invoke-Safe -TimeoutSec 25 -Label 'Installed software' -Script $swScript
$avInstalledFamilies = @{}
$perfLines.Add('Installed software (Uninstall registry keys, updates hidden):')
if ($swRes.Ok -and -not (([string]$swRes.Error).Trim() -and @($swRes.Output | Where-Object { $_ }).Count -eq 0)) {
    $seen = @{}
    $apps = New-Object System.Collections.Generic.List[object]
    foreach ($a in @($swRes.Output | Where-Object { $_ })) {
        $k = $a.Name.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $apps.Add($a)
    }
    $perfLines.Add(('   Total installed programs: {0}' -f $apps.Count))
    $dated = @($apps | Where-Object { $_.InstallDate -match '^\d{8}$' })
    $perfLines.Add('   15 most recently installed:')
    if ($dated.Count -lt 5) { $perfLines.Add(('   (only {0} entries record an install date - order is approximate)' -f $dated.Count)) }
    $ordered = @($apps | Sort-Object @{ Expression = { if ($_.InstallDate -match '^\d{8}$') { [string]$_.InstallDate } else { '' } }; Descending = $true }, Name | Select-Object -First 15)
    foreach ($a in $ordered) {
        $dt = 'undated'
        if ($a.InstallDate -match '^(\d{4})(\d{2})(\d{2})$') { $dt = '{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3] }
        $perfLines.Add(('      {0,-10} {1}{2}' -f $dt, $a.Name, $(if ($a.Publisher) { '  (' + (Short $a.Publisher 40) + ')' } else { '' })))
    }
    $patterns = @(
        @{ Cat = 'PUP'; Label = 'PUP / junk optimizer'; Rx = '(?i)\b(PC ?Accelerate( Pro)?|Advanced SystemCare|Driver ?Booster|Driver ?Update(r)?|DriverPack|IObit|Auslogics|CCleaner|Reimage|PC ?App ?Store|Segurazo|One ?Cleaner|MacKeeper|Restoro|MyPC ?Backup|Slimware|Slim ?Cleaner|RegClean( Pro|er)?|Wise (Care|Registry|Disk Cleaner)|Glary|Systweak|Advanced System Optimizer|PC ?Helpsoft|Driver ?Reviver)\b' }
        @{ Cat = 'ADWARE'; Label = 'Bundled adware'; Rx = '(?i)\b(Search Protect|Conduit|Ask Toolbar|Babylon|SweetIM|Coupon ?Printer|ShopAtHome|PriceGong|Web ?Companion|BrowseFox|CrossRider|Mindspark|Spigot|Wajam|Trovi|MyWebSearch|Media ?Buzz|Fun ?Moods|Optimizer ?Pro)\b' }
        @{ Cat = 'OEM'; Label = 'OEM bloat'; Rx = '(?i)\b(McAfee|Norton|WildTangent|Candy Crush|Booking\.com|ExpressVPN|Dropbox promotion|TikTok|Spotify|Disney\+|Facebook|Instagram|Dolby Access|CyberLink|PowerDirector|PhotoDirector|SupportAssist|My ?Dell|Dell Customer Connect|HP (JumpStart|Documentation|Support Assistant|Smart)|Lenovo (Vantage|Utility|Now)|MSI (Dragon Center|Center)|Armoury Crate|Killer (Control Center|Performance Suite)|Realtek Audio Console)\b' }
        @{ Cat = 'AV'; Label = 'Antivirus'; Rx = '(?i)\b(Windows Defender|Microsoft Defender|McAfee|Norton|Symantec|Avast|AVG|Avira|Bitdefender|Kaspersky|ESET|Malwarebytes|Sophos|Trend Micro|Webroot|Panda|G ?DATA|F-Secure|TotalAV|Total ?Defense|ZoneAlarm|VIPRE|Comodo|BullGuard|Emsisoft|SentinelOne|CrowdStrike|Cylance)\b' }
        @{ Cat = 'RMM'; Label = 'RMM / remote access'; Rx = '(?i)\b(TeamViewer|AnyDesk|ScreenConnect|ConnectWise|Splashtop|LogMeIn|GoToMyPC|GoTo Resolve|RustDesk|NinjaOne|NinjaRMM|N-able|N-central|Take Control|Kaseya|Datto|Atera\w*|Syncro|Pulseway|Action1|RemotePC|Chrome Remote Desktop|VNC|MeshCentral)\b' }
    )
    $found = @{}
    foreach ($c in @('PUP', 'ADWARE', 'OEM', 'AV', 'RMM')) { $found[$c] = New-Object System.Collections.Generic.List[string] }
    $rmmFamilies = @{}
    foreach ($a in $apps) {
        foreach ($pt in $patterns) {
            $m = [regex]::Match($a.Name, $pt.Rx)
            if (-not $m.Success) { continue }
            $found[$pt.Cat].Add($a.Name)
            $fam = $m.Groups[1].Value.ToLowerInvariant() -replace '\s+', ''
            if ($pt.Cat -eq 'AV') {
                if ($fam -match 'defender') { $fam = 'defender' }
                $avInstalledFamilies[$fam] = $true
            }
            if ($pt.Cat -eq 'RMM') {
                if ($fam -match '^(screenconnect|connectwise)$') { $fam = 'connectwise' }
                if ($fam -match '^(ninjarmm|ninjaone)$') { $fam = 'ninjaone' }
                if ($fam -match '^(n-able|n-central|takecontrol)$') { $fam = 'n-able' }
                if ($fam -match '^(logmein|gotomypc|gotoresolve)$') { $fam = 'logmein' }
                $rmmFamilies[$fam] = $true
            }
        }
    }
    foreach ($pt in $patterns) {
        $names = @($found[$pt.Cat] | Select-Object -Unique)
        if ($names.Count -gt 0) { $perfLines.Add(('   {0,-22}: {1}' -f $pt.Label, ((@($names | ForEach-Object { Short $_ 50 })) -join '; '))) }
    }
    $pupAll = @(@($found['PUP']) + @($found['ADWARE']) | Select-Object -Unique)
    if ($pupAll.Count -gt 0) { Add-Flag 'WARN' ("Possible PUP / adware installed: {0}" -f ((@($pupAll | Select-Object -First 5 | ForEach-Object { Short $_ 40 })) -join '; ')) }
    $oemOnly = @($found['OEM'] | Where-Object { $found['AV'] -notcontains $_ } | Select-Object -Unique)
    if ($oemOnly.Count -gt 0) { Add-Flag 'INFO' ("OEM preinstalled / promo software present ({0} item(s)): {1}" -f $oemOnly.Count, ((@($oemOnly | Select-Object -First 5 | ForEach-Object { Short $_ 40 })) -join '; ')) }
    $rmmCount = $rmmFamilies.Count
    if ($rmmCount -ge 2) { Add-Flag 'WARN' ("{0} different RMM / remote-access families installed ({1}) - check who has remote access" -f $rmmCount, (@($rmmFamilies.Keys | Sort-Object) -join ', ')) }
    elseif ($rmmCount -eq 1) { Add-Flag 'INFO' ("RMM / remote-access software installed: {0}" -f (@($rmmFamilies.Keys) -join ', ')) }
} else {
    $perfLines.Add(('   Unavailable ({0})' -f (Short $swRes.Error 140)))
}
$perfLines.Add('')

# ---- 2.7 boot performance --------------------------------------------------------
# NOTE: the XML property is appended from a single-quoted string so that $_ is kept literally (v1.2.0 bug).
$bootText = 'Get-WinEvent -FilterHashtable @{ LogName = ''Microsoft-Windows-Diagnostics-Performance/Operational''; Id = 100 } -MaxEvents 5 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ TimeCreated = ' + '$_.TimeCreated' + '; Xml = '
$bootText = $bootText + '$_.ToXml() } }'
$bootScript = [scriptblock]::Create($bootText)
$bootRes = Invoke-Safe -TimeoutSec 15 -Label 'Boot performance events' -Script $bootScript
$perfLines.Add('Boot performance (Diagnostics-Performance log):')
$bootMs = New-Object System.Collections.Generic.List[double]
$bootTimedOut = (-not $bootRes.Ok) -and ([string]$bootRes.Error -match '(?i)timed out|timeout')
function Read-EventDataXml {
    param([string]$Xml)
    $data = @{}
    try {
        [xml]$x = $Xml
        foreach ($d in @($x.Event.EventData.Data)) { if ($d -and $d.Name) { $data[[string]$d.Name] = [string]$d.'#text' } }
    } catch { }
    return $data
}
if ($bootRes.Ok -and @($bootRes.Output | Where-Object { $_ }).Count -gt 0) {
    $bootEvents = @($bootRes.Output | Where-Object { $_ })
    $perfLines.Add(('   {0,-19} {1,10} {2,12} {3,12}  {4}' -f 'Boot start', 'Boot s', 'Main path s', 'Post boot s', 'Reboot after install'))
    foreach ($e in $bootEvents) {
        $data = Read-EventDataXml ([string]$e.Xml)
        $bt = $null
        try { if ($data['BootTime']) { $bt = [double]$data['BootTime'] } } catch { }
        if ($null -ne $bt) { $bootMs.Add($bt) }
        $mp = $null; $pb = $null
        try { if ($data['MainPathBootTime']) { $mp = [double]$data['MainPathBootTime'] / 1000 } } catch { }
        try { if ($data['BootPostBootTime']) { $pb = [double]$data['BootPostBootTime'] / 1000 } } catch { }
        $when = ''
        try {
            if ($data['BootStartTime']) { $when = ([datetime]$data['BootStartTime']).ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
            else { $when = ([datetime]$e.TimeCreated).ToString('yyyy-MM-dd HH:mm') }
        } catch { }
        $perfLines.Add(('   {0,-19} {1,10} {2,12} {3,12}  {4}' -f $when, $(if ($null -ne $bt) { '{0:N1}' -f ($bt / 1000) } else { 'n/a' }), $(if ($null -ne $mp) { '{0:N1}' -f $mp } else { 'n/a' }), $(if ($null -ne $pb) { '{0:N1}' -f $pb } else { 'n/a' }), (Val $data['BootIsRebootAfterInstall'])))
    }
    if ($bootMs.Count -gt 0) {
        $latest = $bootMs[0]
        $sortedMs = @($bootMs | Sort-Object)
        $mid = [int][math]::Floor($sortedMs.Count / 2)
        $median = $sortedMs[$mid]
        if ($sortedMs.Count % 2 -eq 0) { $median = ($sortedMs[$mid - 1] + $sortedMs[$mid]) / 2 }
        if ($latest -ge 90000 -or $median -ge 90000) { Add-Flag 'WARN' ("Slow boot: latest {0:N0} s, median of last {1} boots {2:N0} s" -f ($latest / 1000), $bootMs.Count, ($median / 1000)) }
        elseif ($latest -ge 60000 -or $median -ge 60000) { Add-Flag 'INFO' ("Boot time: latest {0:N0} s, median of last {1} boots {2:N0} s" -f ($latest / 1000), $bootMs.Count, ($median / 1000)) }
    }
    if (-not $bootTimedOut) {
        $degText = 'Get-WinEvent -FilterHashtable @{ LogName = ''Microsoft-Windows-Diagnostics-Performance/Operational''; Id = 101, 102, 103 } -MaxEvents 30 -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Id = ' + '$_.Id' + '; Xml = '
        $degText = $degText + '$_.ToXml() } }'
        $degRes = Invoke-Safe -TimeoutSec 15 -Label 'Boot degradation events' -Script ([scriptblock]::Create($degText))
        if ($degRes.Ok) {
            $degGroups = @{}
            foreach ($e in @($degRes.Output | Where-Object { $_ })) {
                $data = Read-EventDataXml ([string]$e.Xml)
                $nm = [string]$data['FriendlyName']
                if (-not $nm) { $nm = [string]$data['Name'] }
                if (-not $nm) { continue }
                $kind = 'Other'
                if ([int]$e.Id -eq 101) { $kind = 'App' } elseif ([int]$e.Id -eq 102) { $kind = 'Driver' } elseif ([int]$e.Id -eq 103) { $kind = 'Service' }
                $key = '{0}|{1}' -f $kind, $nm.ToLowerInvariant()
                if (-not $degGroups.ContainsKey($key)) { $degGroups[$key] = [pscustomobject]@{ Kind = $kind; Name = $nm; Count = 0; DegMs = 0.0 } }
                $degGroups[$key].Count++
                try { if ($data['DegradationTime']) { $degGroups[$key].DegMs += [double]$data['DegradationTime'] } } catch { }
            }
            if ($degGroups.Count -gt 0) {
                $perfLines.Add('   Top 5 boot slowdowns (app/driver/service degradation events, last 30):')
                foreach ($g in @($degGroups.Values | Sort-Object DegMs -Descending | Select-Object -First 5)) {
                    $perfLines.Add(('      {0,-8} {1,-50} x{2,-3} total delay {3:N1} s' -f $g.Kind, (Short $g.Name 50), $g.Count, ($g.DegMs / 1000)))
                }
            } else {
                $perfLines.Add('   No boot degradation events (101-103) recorded.')
            }
        }
    }
} elseif ([string]$bootRes.Error -match '(?i)No events were found' -or ($bootRes.Ok -and -not ([string]$bootRes.Error).Trim())) {
    $perfLines.Add('   no boot events recorded (Fast Startup or log disabled)')
} elseif (-not $isAdmin -or [string]$bootRes.Error -match '(?i)access|denied|unauthorized') {
    $perfLines.Add(('   unavailable (may require Administrator): {0}' -f (Short $bootRes.Error 100)))
} else {
    $perfLines.Add(('   unavailable ({0})' -f (Short $bootRes.Error 120)))
}
$perfLines.Add('')

# ---- 2.8 TEMP file count (bounded, top level only) -------------------------------
$tempCount = 0; $tempAborted = $false
try {
    $swT = [Diagnostics.Stopwatch]::StartNew()
    foreach ($f in [System.IO.Directory]::EnumerateFileSystemEntries($env:TEMP)) {
        $tempCount++
        if ($tempCount -ge 20000) { break }
        if (($tempCount % 500) -eq 0 -and $swT.ElapsedMilliseconds -gt 300) { $tempAborted = $true; break }
    }
    $swT.Stop()
    $perfLines.Add(('User TEMP folder   : {0}{1} top-level items ({2})' -f $tempCount, $(if ($tempAborted) { '+' } else { '' }), $env:TEMP))
    if ($tempCount -gt 10000) { Add-Flag 'INFO' ("User TEMP folder has {0}{1} top-level items - a large temp folder can slow apps" -f $tempCount, $(if ($tempAborted) { '+' } else { '' })) }
} catch {
    $perfLines.Add('User TEMP folder   : could not count items')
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

# ------------------------------------------------------ bench expansion -----
# v1.2.0 additions: all strictly read-only, built-in Windows tools only, each
# external command / CIM query runs through Invoke-Safe with a hard timeout.
$benchLines = New-Object System.Collections.Generic.List[string]

# Reads the last $MaxBytes of a (possibly huge) text file without loading it all.
# Handles UTF-8/ANSI and UTF-16 LE log files.
function Read-TailText {
    param([string]$Path, [int]$MaxBytes = 524288)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        $len = $fs.Length
        $start = [int64]0
        if ($len -gt $MaxBytes) { $start = $len - $MaxBytes }
        [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] ([int]($len - $start))
        $read = 0
        while ($read -lt $buf.Length) {
            $n = $fs.Read($buf, $read, $buf.Length - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        $enc = [System.Text.Encoding]::UTF8
        if ($buf.Length -ge 2 -and $buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) { $enc = [System.Text.Encoding]::Unicode }
        elseif ($buf.Length -ge 4 -and $buf[1] -eq 0 -and $buf[3] -eq 0) { $enc = [System.Text.Encoding]::Unicode }
        return $enc.GetString($buf, 0, $read)
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Get-BlVolumeKind {
    param($DriveLetter, $VolumeType)
    $dl = ([string]$DriveLetter).Trim().TrimEnd('\')
    $sys = ([string]$env:SystemDrive).Trim().TrimEnd('\')
    if (-not $sys) { $sys = 'C:' }
    $driveType = $null
    if ($dl) {
        try {
            $ld = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $dl) -ErrorAction Stop
            if ($ld) { $driveType = [int]$ld.DriveType }
        } catch { }
    }
    if ($dl -and ($dl -ieq $sys)) { return 'OS' }
    if ($driveType -eq 2) { return 'Removable' }
    $vtNum = $null
    try { if ($null -ne $VolumeType -and ([string]$VolumeType).Trim() -ne '') { $vtNum = [int]$VolumeType } } catch { }
    if ($vtNum -eq 2) { return 'Removable' }
    return 'Data'
}

# --- 1. BitLocker (status only - recovery keys / protectors are NEVER queried) --
Write-Host '   - BitLocker / device identity / GPU TDR / network extras'
$benchLines.Add('BitLocker status (status only - recovery keys and protectors are never read):')
$blRes = Invoke-Safe -TimeoutSec 15 -Label 'BitLocker status' -Script {
    Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop |
        Select-Object DriveLetter, ProtectionStatus, ConversionStatus, EncryptionMethod, VolumeType
}
$blShown = $false
if ($blRes.Ok -and @($blRes.Output | Where-Object { $_ }).Count -gt 0) {
    $convMap = @{ 0 = 'Fully decrypted'; 1 = 'Fully encrypted'; 2 = 'Encryption in progress'; 3 = 'Decryption in progress'; 4 = 'Encryption paused'; 5 = 'Decryption paused' }
    $protMap = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' }
    foreach ($v in @($blRes.Output | Where-Object { $_ })) {
        $blShown = $true
        $ps = [int]$v.ProtectionStatus; $cs = [int]$v.ConversionStatus
        $psT = 'Unknown'; if ($protMap.ContainsKey($ps)) { $psT = $protMap[$ps] }
        $csT = [string]$cs; if ($convMap.ContainsKey($cs)) { $csT = $convMap[$cs] }
        # Win32_EncryptableVolume VolumeType: 0 = OS volume, 1 = fixed data, 2 = removable data.
        $vt = Get-BlVolumeKind -DriveLetter $v.DriveLetter -VolumeType $v.VolumeType
        $benchLines.Add(('   {0,-4} ({1})  Protection={2}  Conversion={3}' -f (Val $v.DriveLetter '?:'), $vt, $psT, $csT))
        if ($cs -eq 1 -or $cs -eq 2 -or $cs -eq 4) {
            if ($ps -eq 1) { Add-Flag 'INFO' ("BitLocker is ON (protected) on {0} - have the recovery key ready before BIOS/firmware/hardware changes" -f (Val $v.DriveLetter 'a volume')) }
            else { Add-Flag 'WARN' ("BitLocker on {0}: volume encrypted but protection is {1} (suspended or off)" -f (Val $v.DriveLetter 'a volume'), $psT.ToLowerInvariant()) }
        }
    }
}
if (-not $blShown) {
    $mb = Invoke-CmdSafe -Exe 'manage-bde.exe' -Arguments '-status' -TimeoutSec 12 -Label 'manage-bde -status'
    if ($mb.Ok -and $mb.Text -match '(?im)^\s*(Volume|Conversion Status)') {
        $cur = ''
        foreach ($line in ($mb.Text -split '\r?\n')) {
            if ($line -match '^\s*Volume\s+(.+)$') { $cur = $Matches[1].Trim(); $benchLines.Add(('   Volume {0}' -f $cur)); continue }
            if ($line -match '^\s*(Conversion Status|Protection Status|Percentage Encrypted|Encryption Method|Lock Status):\s*(.+)$') {
                $benchLines.Add(('      {0}: {1}' -f $Matches[1], $Matches[2].Trim()))
                if ($Matches[1] -eq 'Protection Status' -and $Matches[2] -match 'Protection Off' -and $cur) { }
            }
        }
        $blShown = $true
    } else {
        $why = [string]$blRes.Error
        if (-not $why.Trim()) { $why = [string]$mb.Error }
        if (-not $why.Trim()) { $why = [string]$mb.Text }
        $denied = ($why -match '(?i)access.{0,3}denied|access is denied|denied|unauthorized|privilege|0x80041003|administrator|Exception calling "EndInvoke"')
        if ((-not $isAdmin) -and ($denied -or -not $why.Trim() -or $why -match '(?i)Exception calling')) {
            $benchLines.Add('   Requires Administrator (BitLocker status is not readable as Standard User)')
        } elseif ($denied) {
            $benchLines.Add('   Requires Administrator (access denied reading BitLocker status)')
        } else {
            if (-not $why.Trim()) { $why = 'no BitLocker volumes reported (Home edition or BitLocker not available)' }
            $benchLines.Add(('   Unavailable ({0})' -f (Short ($why -replace '\s+', ' ') 160)))
        }
    }
}

# --- 2. Domain / Entra ID join ------------------------------------------------
$benchLines.Add('')
$benchLines.Add('Domain / Microsoft Entra ID (Azure AD) join status:')
if ($cs) {
    $dj = 'Workgroup'
    if ($cs.PartOfDomain) { $dj = 'Domain' }
    $benchLines.Add(('   Win32_ComputerSystem : {0} = {1}   DomainRole={2}' -f $dj, (Val $cs.Domain), (Val $cs.DomainRole)))
}
$ds = Invoke-CmdSafe -Exe 'dsregcmd.exe' -Arguments '/status' -TimeoutSec 12 -Label 'dsregcmd /status'
if ($ds.Ok -and $ds.Text) {
    $want = @('AzureAdJoined', 'EnterpriseJoined', 'DomainJoined', 'DomainName', 'WorkplaceJoined', 'AzureAdPrt', 'WamDefaultSet', 'WorkplaceTenantName', 'TenantName', 'DeviceAuthStatus', 'IsDeviceJoined')
    $seenK = @{}
    foreach ($line in ($ds.Text -split '\r?\n')) {
        if ($line -match '^\s*([A-Za-z]+)\s*:\s*(.*?)\s*$') {
            $k = $Matches[1]; $val = $Matches[2]
            if ($want -contains $k -and -not $seenK.ContainsKey($k)) {
                $seenK[$k] = $true
                if ($k -eq 'WorkplaceTenantName' -or $k -eq 'TenantName') { $val = Short $val 60 }
                $benchLines.Add(('   dsregcmd {0,-18}: {1}' -f $k, (Val $val)))
            }
        }
    }
    if ($seenK.Count -eq 0) { $benchLines.Add('   dsregcmd /status returned no recognizable join fields.') }
} else {
    $benchLines.Add(('   dsregcmd /status unavailable ({0})' -f (Short $ds.Error 120)))
}

# --- 3. GPU TDR (Display 4101) + LiveKernelReports breakdown ------------------
$benchLines.Add('')
$tdr = Get-EventsSafe -LogName 'System' -Extra "Id=4101; ProviderName='Display'; StartTime=(Get-Date).AddDays(-30)" -Max 100 -Label 'Display 4101 TDR'
$tdrEvs = @()
if ($tdr.Ok) { $tdrEvs = @($tdr.Output | Where-Object { $_ }) }
$benchLines.Add(('GPU Timeout Detection & Recovery (Display event 4101, last 30 days): {0} event(s)' -f $tdrEvs.Count))
foreach ($e in ($tdrEvs | Select-Object -First 5)) {
    $benchLines.Add(('   {0}  {1}' -f (Fmt-Date $e.TimeCreated), (Short $e.Message 200)))
}
if ($tdrEvs.Count -ge 3) { Add-Flag 'WARN' ("{0} display driver timeout/recovery (TDR 4101) events in the last 30 days - GPU driver, GPU hardware, or overheating" -f $tdrEvs.Count) }
elseif ($tdrEvs.Count -gt 0) { Add-Flag 'INFO' ("{0} display driver timeout/recovery (TDR 4101) event(s) in the last 30 days" -f $tdrEvs.Count) }

$benchLines.Add('LiveKernelReports by subfolder:')
if (Test-Path -LiteralPath $liveKrnl) {
    try {
        $lkAll = @(Get-ChildItem -LiteralPath $liveKrnl -Recurse -Filter '*.dmp' -File -ErrorAction Stop)
        if ($lkAll.Count -eq 0) { $benchLines.Add('   (no live kernel dumps)') }
        else {
            $groups = @($lkAll | Group-Object { $rel = $_.DirectoryName.Substring($liveKrnl.Length).Trim('\'); if ($rel) { $rel } else { '(root)' } } | Sort-Object Count -Descending)
            foreach ($g in ($groups | Select-Object -First 15)) {
                $newest = $g.Group | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                $benchLines.Add(('   {0,-28} {1,4} dump(s)   newest {2}' -f $g.Name, $g.Count, $newest.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))
            }
        }
    } catch { $benchLines.Add(('   Unable to list ({0})' -f (Short $_.Exception.Message 120))) }
} else {
    $benchLines.Add('   (LiveKernelReports folder not present)')
}

# --- 4. Proxy, Wi-Fi, down/disabled NICs --------------------------------------
$benchLines.Add('')
$benchLines.Add('Proxy settings:')
$ieProxyEnable = Get-RegValueSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyEnable'
$ieProxyServer = Get-RegValueSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyServer'
$iePac = Get-RegValueSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'AutoConfigURL'
$ieAutoDetect = Get-RegValueSafe 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'AutoDetect'
$peTxt = 'off'; if ([int]$ieProxyEnable -eq 1) { $peTxt = 'ON' }
$adTxt = 'off'; if ([int]$ieAutoDetect -eq 1) { $adTxt = 'on' }
$benchLines.Add(('   User (WinINET) proxy : {0}  server={1}  PAC={2}  auto-detect={3}' -f $peTxt, (Val $ieProxyServer 'none'), (Val $iePac 'none'), $adTxt))
$wh = Invoke-CmdSafe -Exe 'netsh.exe' -Arguments 'winhttp show proxy' -TimeoutSec 8 -Label 'netsh winhttp show proxy'
if ($wh.Ok -and $wh.Text) {
    $whLines = @($wh.Text -split '\r?\n' | Where-Object { $_.Trim() -ne '' -and $_ -notmatch 'Current WinHTTP proxy settings' } | ForEach-Object { $_.Trim() })
    $benchLines.Add(('   System (WinHTTP)     : {0}' -f (($whLines | Select-Object -First 3) -join ' | ')))
}
if ([int]$ieProxyEnable -eq 1 -or $iePac) { Add-Flag 'INFO' 'A user proxy or PAC script is configured - check it if websites/updates fail' }

$benchLines.Add('Wi-Fi interfaces (netsh wlan show interfaces):')
$wl = Invoke-CmdSafe -Exe 'netsh.exe' -Arguments 'wlan show interfaces' -TimeoutSec 8 -Label 'netsh wlan show interfaces'
if ($wl.Ok -and $wl.Text -match '(?im)^\s*Name\s*:') {
    $wlanKeys = @('Name', 'Description', 'State', 'SSID', 'BSSID', 'Band', 'Channel', 'Radio type', 'Authentication', 'Signal', 'Receive rate (Mbps)', 'Transmit rate (Mbps)')
    foreach ($line in ($wl.Text -split '\r?\n')) {
        if ($line -match '^\s*([^:]+?)\s*:\s*(.*?)\s*$') {
            $k = $Matches[1].Trim(); $val = $Matches[2]
            if ($wlanKeys -contains $k) {
                if ($k -eq 'Name') { $benchLines.Add('') ; if ($benchLines[$benchLines.Count - 1] -eq '') { $benchLines.RemoveAt($benchLines.Count - 1) } }
                if (($k -eq 'SSID' -or $k -eq 'BSSID') -and $Redact -and $val) {
                    if ($k -eq 'SSID') { $val = '[REDACTED-SSID]' } else { $val = '[REDACTED-MAC]' }
                }
                $benchLines.Add(('   {0,-20}: {1}' -f $k, (Val $val)))
            }
        }
    }
} else {
    $wtxt = ($wl.Text + ' ' + $wl.Error)
    if ($wtxt -match '(?i)no wireless interface|not running|wlansvc') { $benchLines.Add('   No wireless interface (or WLAN AutoConfig service not running).') }
    else { $benchLines.Add(('   Unavailable ({0})' -f (Short $wtxt 120))) }
}

$benchLines.Add('')
$benchLines.Add('Network adapters that are Down / Disabled / Disconnected:')
$naRes = Invoke-Safe -TimeoutSec 12 -Label 'Get-NetAdapter' -Script {
    Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object Name, InterfaceDescription, Status, AdminStatus, LinkSpeed, HardwareInterface, Virtual
}
if ($naRes.Ok) {
    $downList = @($naRes.Output | Where-Object { $_ -and $_.HardwareInterface -and ([string]$_.Status -ne 'Up') })
    if ($downList.Count -eq 0) { $benchLines.Add('   (none - all physical adapters are Up)') }
    foreach ($a in ($downList | Select-Object -First 15)) {
        $st = [string]$a.Status
        if ([string]$a.AdminStatus -eq 'Down' -or $st -eq 'Disabled') { $st = 'Disabled' }
        $benchLines.Add(('   {0,-24} {1,-14} {2}' -f (Short $a.Name 24), $st, (Short $a.InterfaceDescription 60)))
    }
} else {
    $benchLines.Add(('   Unavailable ({0})' -f (Short $naRes.Error 120)))
}

# --- 5. Partition style, EFI, pagefile ----------------------------------------
$benchLines.Add('')
$benchLines.Add('Disks / partition style (Get-Disk):')
$gdRes = Invoke-Safe -TimeoutSec 12 -Label 'Get-Disk' -Script {
    Get-Disk -ErrorAction Stop | Select-Object Number, FriendlyName, PartitionStyle, BusType, OperationalStatus, IsBoot, IsSystem, Size
}
if ($gdRes.Ok) {
    foreach ($d in @($gdRes.Output | Where-Object { $_ } | Sort-Object Number)) {
        $benchLines.Add(('   Disk {0}  {1,-32} {2,-4} {3,-6} Boot={4} System={5} {6}' -f $d.Number, (Short $d.FriendlyName 32), (Val $d.PartitionStyle), (Val $d.BusType), $d.IsBoot, $d.IsSystem, (Fmt-GB $d.Size)))
    }
} else { $benchLines.Add(('   Unavailable ({0})' -f (Short $gdRes.Error 120))) }

$benchLines.Add('EFI System Partition:')
$efiRes = Invoke-Safe -TimeoutSec 12 -Label 'EFI partition' -Script {
    Get-Partition -ErrorAction Stop | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -or $_.MbrType -eq 0xEF -or $_.Type -match 'System' } | ForEach-Object {
        $pt = $_
        $vol = $null
        try { $vol = $pt | Get-Volume -ErrorAction Stop } catch { }
        $fs = $null; $sz = $pt.Size; $free = $null
        if ($vol) { $fs = $vol.FileSystem; if ($vol.Size) { $sz = $vol.Size }; $free = $vol.SizeRemaining }
        if (-not $fs) {
            try {
                $v2 = Get-CimInstance -ClassName Win32_Volume -Filter ("DeviceID='{0}'" -f $pt.AccessPaths[0].Replace('\', '\\')) -ErrorAction Stop
                if ($v2) { $fs = $v2.FileSystem; $free = $v2.FreeSpace; if ($v2.Capacity) { $sz = $v2.Capacity } }
            } catch { }
        }
        [pscustomobject]@{ Disk = $pt.DiskNumber; Part = $pt.PartitionNumber; Size = $sz; Free = $free; FS = $fs }
    }
}
if ($efiRes.Ok -and @($efiRes.Output | Where-Object { $_ }).Count -gt 0) {
    foreach ($e in @($efiRes.Output | Where-Object { $_ })) {
        $pctFree = $null
        if ($null -ne $e.Free -and $e.Size -gt 0) { $pctFree = [math]::Round(100 * [double]$e.Free / [double]$e.Size, 1) }
        $freeMB = 'n/a'
        if ($null -ne $e.Free) { $freeMB = ('{0:N0} MB' -f ([double]$e.Free / 1MB)) }
        $benchLines.Add(('   Disk {0} Partition {1}: FS={2}  Size={3:N0} MB  Free={4} ({5}%)' -f $e.Disk, $e.Part, (Val $e.FS), ([double]$e.Size / 1MB), $freeMB, (Val $pctFree)))
        if ($null -ne $e.Free) {
            $fm = [double]$e.Free / 1MB
            if ($fm -lt 20) { Add-Flag 'WARN' ("EFI System Partition on disk {0} has only {1:N0} MB free - Windows updates that service the boot files can fail" -f $e.Disk, $fm) }
            elseif ($null -ne $pctFree -and $pctFree -lt 15) { Add-Flag 'INFO' ("EFI System Partition on disk {0} is {1}% free" -f $e.Disk, $pctFree) }
        }
    }
} else {
    $benchLines.Add(('   Not found or unavailable ({0})' -f (Short $(if ($efiRes.Error) { $efiRes.Error } else { 'no EFI/System partition detected - legacy BIOS/MBR?' }) 120)))
}

$benchLines.Add('Pagefile:')
$csPf = $null
try { $csPf = $cs.AutomaticManagedPagefile } catch { }
$benchLines.Add(('   Automatically managed : {0}' -f (Val $csPf)))
$pfu = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
foreach ($pf in $pfu) {
    $benchLines.Add(('   {0}  Allocated={1} MB  CurrentUsage={2} MB  PeakUsage={3} MB' -f (Val $pf.Name), (Val $pf.AllocatedBaseSize), (Val $pf.CurrentUsage), (Val $pf.PeakUsage)))
    try {
        if ($pf.AllocatedBaseSize -gt 0 -and (100 * [double]$pf.PeakUsage / [double]$pf.AllocatedBaseSize) -ge 90) {
            Add-Flag 'INFO' ("Pagefile {0} peak usage is {1} MB of {2} MB allocated" -f $pf.Name, $pf.PeakUsage, $pf.AllocatedBaseSize)
        }
    } catch { }
}
if ($pfu.Count -eq 0) {
    $benchLines.Add('   No pagefile in use (Win32_PageFileUsage returned nothing).')
    Add-Flag 'INFO' 'No pagefile detected - crash dumps cannot be written without a pagefile on the system drive'
}
$pfs = @(Get-CimInstance Win32_PageFileSetting -ErrorAction SilentlyContinue)
foreach ($s in $pfs) { $benchLines.Add(('   Setting: {0}  Initial={1} MB  Maximum={2} MB' -f (Val $s.Name), (Val $s.InitialSize), (Val $s.MaximumSize))) }

# --- 6. Intel VMD / RST / RAID controllers ------------------------------------
$benchLines.Add('')
$benchLines.Add('Storage controllers / Intel VMD / RST / RAID:')
$ctlRes = Invoke-Safe -TimeoutSec 15 -Label 'Storage controllers' -Script {
    Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object {
        ($_.PNPClass -in @('SCSIAdapter', 'HDC')) -or ($_.Name -match '(?i)VMD|RST|Rapid Storage|RAID|VROC|MegaRAID|Smart Array')
    } | Select-Object Name, PNPClass, DeviceID, ConfigManagerErrorCode
}
$raidFound = $false
if ($ctlRes.Ok) {
    $ctls = @($ctlRes.Output | Where-Object { $_ })
    if ($ctls.Count -eq 0) { $benchLines.Add('   (no storage controllers reported)') }
    foreach ($c in ($ctls | Select-Object -First 20)) {
        $tag = ''
        if ($c.Name -match '(?i)VMD|Volume Management Device') { $tag = '  <-- Intel VMD'; $raidFound = $true }
        elseif ($c.Name -match '(?i)RST|Rapid Storage') { $tag = '  <-- Intel RST'; $raidFound = $true }
        elseif ($c.Name -match '(?i)RAID|VROC|MegaRAID|Smart Array') { $tag = '  <-- RAID'; $raidFound = $true }
        $benchLines.Add(('   [{0}]  {1}  (code {2}){3}' -f (Val $c.PNPClass), (Val $c.Name), (Val $c.ConfigManagerErrorCode '0'), $tag))
    }
    $raidDisks = @()
    if ($pdRes.Ok) { $raidDisks = @($pdRes.Output | Where-Object { $_ -and ([string]$_.BusType -match 'RAID') }) }
    if ($raidDisks.Count -gt 0) { $raidFound = $true }
} 
if ($raidFound) {
    $benchLines.Add('   NOTE: Intel VMD / RST / RAID detected - SMART and reliability data may be hidden behind the controller.')
    Add-Flag 'INFO' 'Intel VMD / RST / RAID storage controller detected - SMART data may be hidden; check the vendor/Intel RST tool if drive health is unclear'
}

# --- 7. Windows Update & CBS health -------------------------------------------
$benchLines.Add('')
$wu = Get-EventsSafe -LogName 'System' -Extra "ProviderName='Microsoft-Windows-WindowsUpdateClient'; Level=2; StartTime=(Get-Date).AddDays(-30)" -Max 200 -Label 'WindowsUpdateClient errors'
$wuEvs = @()
if ($wu.Ok) { $wuEvs = @($wu.Output | Where-Object { $_ }) }
$benchLines.Add(('Windows Update errors (WindowsUpdateClient, last 30 days): {0} event(s)' -f $wuEvs.Count))
if ($wuEvs.Count -gt 0) {
    $wg = @($wuEvs | Group-Object Id | Sort-Object Count -Descending)
    foreach ($g in ($wg | Select-Object -First 6)) {
        $latest = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        $benchLines.Add(('   ID {0,-5} x{1,-4} latest {2}  {3}' -f $g.Name, $g.Count, (Fmt-Date $latest.TimeCreated), (Short $latest.Message 220)))
    }
    if ($wuEvs.Count -ge 5) { Add-Flag 'WARN' ("{0} Windows Update failure event(s) in the last 30 days" -f $wuEvs.Count) }
    else { Add-Flag 'INFO' ("{0} Windows Update failure event(s) in the last 30 days" -f $wuEvs.Count) }
}
$cbs = Join-Path $winDir 'Logs\CBS\CBS.log'
$benchLines.Add('CBS log corruption / repair failures (tail of Logs\CBS\CBS.log):')
if (Test-Path -LiteralPath $cbs) {
    try {
        $fi = Get-Item -LiteralPath $cbs -ErrorAction Stop
        $txt = Read-TailText -Path $cbs -MaxBytes 524288
        $hits = @($txt -split '\r?\n' | Where-Object { $_ -match '(?i)corrupt|cannot repair|Failed to repair|repair failed|CBS_E_|STATUS_SXS_COMPONENT_STORE_CORRUPT|0x800f081f|0x800f0831' })
        $benchLines.Add(('   CBS.log size {0:N1} MB, last written {1}; scanned last 512 KB: {2} matching line(s)' -f ($fi.Length / 1MB), $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $hits.Count))
        foreach ($h in ($hits | Select-Object -Last 8)) { $benchLines.Add(('   {0}' -f (Short $h 230))) }
        $bad = @($hits | Where-Object { $_ -match '(?i)cannot repair|Failed to repair|repair failed|component store.*corrupt|STATUS_SXS_COMPONENT_STORE_CORRUPT' })
        if ($bad.Count -gt 0) { Add-Flag 'WARN' ("CBS log shows {0} line(s) about corruption that could not be repaired - run DISM /Online /Cleanup-Image /RestoreHealth" -f $bad.Count) }
    } catch { $benchLines.Add(('   Unable to read CBS.log ({0})' -f (Short $_.Exception.Message 120))) }
} else {
    $benchLines.Add('   CBS.log not found or not readable.')
}

# --- 8. Battery & power plan --------------------------------------------------
$benchLines.Add('')
$benchLines.Add('Battery / power plan:')
$bat = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
if ($bat.Count -eq 0) {
    $benchLines.Add('   Battery             : none detected (desktop or battery not reported)')
} else {
    foreach ($b in $bat) {
        $benchLines.Add(('   Battery             : {0}  Charge={1}%  Status={2}  Chemistry={3}' -f (Val $b.Name), (Val $b.EstimatedChargeRemaining), (Val $b.BatteryStatus), (Val $b.Chemistry)))
    }
    $bw = Invoke-Safe -TimeoutSec 10 -Label 'Battery wear (root\wmi)' -Script {
        $design = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryStaticData -ErrorAction SilentlyContinue)
        $full = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue)
        $cyc = @(Get-CimInstance -Namespace 'root\wmi' -ClassName BatteryCycleCount -ErrorAction SilentlyContinue)
        [pscustomobject]@{
            Design = $(if ($design.Count -gt 0) { $design[0].DesignedCapacity } else { $null })
            Full = $(if ($full.Count -gt 0) { $full[0].FullChargedCapacity } else { $null })
            Cycles = $(if ($cyc.Count -gt 0) { $cyc[0].CycleCount } else { $null })
        }
    }
    if ($bw.Ok -and $bw.Output.Count -gt 0 -and $bw.Output[0]) {
        $w = $bw.Output[0]
        $wearTxt = 'n/a'
        try {
            if ($w.Design -gt 0 -and $w.Full -gt 0) {
                $health = [math]::Round(100 * [double]$w.Full / [double]$w.Design, 1)
                $wearTxt = ('{0}% health ({1}% wear)' -f $health, [math]::Round(100 - $health, 1))
                if ($health -lt 60) { Add-Flag 'WARN' ("Battery full-charge capacity is {0}% of design capacity (worn battery)" -f $health) }
            }
        } catch { }
        $benchLines.Add(('   Design capacity     : {0} mWh   Full charge capacity: {1} mWh   {2}' -f (Val $w.Design), (Val $w.Full), $wearTxt))
        $benchLines.Add(('   Cycle count         : {0}' -f (Val $w.Cycles)))
    }
}
# Reuse the powercfg /getactivescheme result already read for the PERFORMANCE section.
if ($script:PowerSchemeRes) { $pp = $script:PowerSchemeRes } else { $pp = Invoke-CmdSafe -Exe 'powercfg.exe' -Arguments '/getactivescheme' -TimeoutSec 8 -Label 'powercfg /getactivescheme' }
if ($pp.Ok -and $pp.Text.Trim()) {
    $benchLines.Add(('   Active power plan   : {0}' -f (Short ($pp.Text.Trim() -replace '\s+', ' ') 120)))
} else {
    $benchLines.Add(('   Active power plan   : unavailable ({0})' -f (Short $pp.Error 100)))
}

# --- 9. Multiple enabled AV products ------------------------------------------
$benchLines.Add('')
$benchLines.Add('Registered antivirus products (SecurityCenter2):')
$enabledAv = New-Object System.Collections.Generic.List[string]
if ($avRes.Ok -and $avRes.Output.Count -gt 0) {
    foreach ($a in @($avRes.Output | Where-Object { $_ })) {
        $state = 'unknown'
        try {
            $hex = '{0:X6}' -f [int]$a.productState
            if ($hex.Substring(2, 2) -in @('10', '11')) { $state = 'enabled' } else { $state = 'disabled' }
        } catch { }
        $benchLines.Add(('   {0,-40} {1}  (productState 0x{2:X6})' -f (Val $a.displayName), $state, [int]$a.productState))
        if ($state -eq 'enabled') { $enabledAv.Add([string]$a.displayName) }
    }
    if ($enabledAv.Count -eq 0 -and @($avRes.Output | Where-Object { $_ }).Count -gt 0) { Add-Flag 'WARN' 'No registered antivirus product is enabled (SecurityCenter2)' }
} else {
    $benchLines.Add('   (none reported or SecurityCenter2 unavailable)')
}
if ($enabledAv.Count -ge 2) {
    Add-Flag 'WARN' ("{0} antivirus products are enabled at the same time ({1}) - possible AV conflict" -f $enabledAv.Count, ($enabledAv -join ', '))
}
if ($avInstalledFamilies -and $avInstalledFamilies.Count -ge 2) {
    $regAvAll = 0
    if ($avRes -and $avRes.Ok) { $regAvAll = @($avRes.Output | Where-Object { $_ }).Count }
    if ($regAvAll -le 1) { Add-Flag 'INFO' ("{0} antivirus products are installed but not all are registered with Windows Security - leftovers may slow the PC" -f $avInstalledFamilies.Count) }
}
$benchLines.Add('')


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
[void]$header.AppendLine('Collector       : Cleryc Triage v1.3.0 by Cleryc Labs (read-only; no customer settings changed)')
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
Add-Section 'PERFORMANCE / SLOW-PC CHECKS'
foreach ($l in $perfLines) { Add-L $l }
Add-Section 'NETWORK / IP / DNS / GATEWAY REACHABILITY'
foreach ($l in $netLines) { Add-L $l }
Add-Section 'BENCH CHECKS - BITLOCKER / JOIN / GPU / NETWORK / STORAGE LAYOUT / UPDATES / POWER / AV'
foreach ($l in $benchLines) { Add-L $l }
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
    # Profile folders whose name contains spaces (e.g. C:\Users\Bob Smith\...): take the whole component up to the next backslash
    foreach ($m in [regex]::Matches($report, '(?i)[A-Z]:\\Users\\([^\\/\r\n"''<>|:*?]+?)(?=[\\/\r\n"'']|$)')) {
        $comp = $m.Groups[1].Value.Trim()
        if ($comp -match '\s') { $users.Add($comp) }
    }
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
    # User SIDs (S-1-5-21-...)
    $report = [regex]::Replace($report, 'S-1-5-21(-\d+){3,5}', 'S-1-5-21-[REDACTED]')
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
