@echo off
setlocal EnableExtensions
title Cleryc Triage v1.3.0 by Cleryc Labs - Portable USB Triage Collector
cd /d "%~dp0"

set "SCRIPT_DIR=%~dp0"
set "PS1=%SCRIPT_DIR%Collect-Triage.ps1"
set "PSARGS=%*"
set "PSHOST=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PSHOST%" set "PSHOST=pwsh.exe"

if not exist "%PS1%" (
    echo.
    echo   ERROR: Collect-Triage.ps1 was not found in "%SCRIPT_DIR%"
    echo   Make sure Run-Triage.bat and Collect-Triage.ps1 are in the same folder.
    goto :end
)

rem ---- Already elevated? Uses WindowsPrincipal instead of "net session", which
rem ---- fails when the Server service is disabled. Run directly, pass CLI args.
set "ISADMIN=0"
for /f "usebackq delims=" %%A in (`"%PSHOST%" -NoProfile -ExecutionPolicy Bypass -Command "try { if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { 'ADMIN' } else { 'USER' } } catch { 'USER' }"`) do set "ROLE=%%A"
if /i "%ROLE%"=="ADMIN" set "ISADMIN=1"
if "%ISADMIN%"=="1" (
    echo.
    echo   [Cleryc] Running as Administrator.
    "%PSHOST%" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
    goto :end
)

rem ---- Does the command line already request -Redact?
set "HASREDACT="
if defined PSARGS echo."%PSARGS%" | find /i "redact" >nul 2>&1 && set "HASREDACT=-Redact"

echo.
echo   ==============================================================
echo    Cleryc Triage v1.3.0 by Cleryc Labs  ^|  Portable USB Triage Collector
echo   ==============================================================
echo    This window is NOT running as Administrator.
echo.
echo     [Y] Elevate to Admin            ^(recommended - unlocks SMART counters ^& full System logs^)
echo     [N] Run as Standard User        ^(no UAC prompt, read-only^)
echo     [R] Elevate to Admin + Redact mode      ^(-Redact^)
echo     [S] Standard User + Redact mode         ^(-Redact^)
echo.
choice /c YNRS /n /m "   Choose [Y/N/R/S]: "
set "SEL=%errorlevel%"

if "%SEL%"=="1" goto :elevate
if "%SEL%"=="2" goto :standard
if "%SEL%"=="3" goto :elevate_redact
if "%SEL%"=="4" goto :standard_redact
echo.
echo   No selection made. Exiting.
goto :end

:standard
echo.
echo   [Cleryc] Running as Standard User ^(read-only^)...
"%PSHOST%" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
goto :end

:standard_redact
echo.
echo   [Cleryc] Running as Standard User with -Redact...
if defined HASREDACT (
    "%PSHOST%" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %*
) else (
    "%PSHOST%" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" -Redact %*
)
goto :end

:elevate
set "ELEV_EXTRA="
goto :do_elevate

:elevate_redact
set "ELEV_EXTRA=-Redact"
if defined HASREDACT set "ELEV_EXTRA="
goto :do_elevate

:do_elevate
set "ELEV_ARGS=%ELEV_EXTRA% %PSARGS%"
echo.
echo   [Cleryc] Requesting Administrator elevation ^(accept the UAC prompt^)...
rem The collector path and arguments are Base64-encoded (UTF-8) and embedded as string
rem literals inside the -EncodedCommand payload. A cross-account UAC elevation (standard
rem domain user elevating with a separate Admin account) starts the elevated process with
rem that Admin user's fresh environment, so inherited variables such as CLERYC_PS1 would be
rem lost. Embedding the values avoids both that and fragile quoting when paths have spaces.
rem All arguments (for example -Redact or -OutputDir "path") are forwarded unchanged.
rem The elevated command is passed as -EncodedCommand and keeps its window open
rem until Enter is pressed so the saved report path and flags stay visible.
set "CLERYC_PS=%PSHOST%"
set "CLERYC_PS1=%PS1%"
set "CLERYC_ARGS=%ELEV_ARGS%"
"%PSHOST%" -NoProfile -ExecutionPolicy Bypass -Command "$ps1B64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$env:CLERYC_PS1)); $argsB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(([string]$env:CLERYC_ARGS).Trim())); $c = '$ps1 = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $ps1B64 + ''')); $rawArgs = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $argsB64 + ''')); $a = @(); if ($rawArgs -and $rawArgs.Trim()) { $a = @([System.Management.Automation.PSParser]::Tokenize($rawArgs, [ref]$null) | Where-Object { $_.Type -in @(''Command'',''CommandArgument'',''CommandParameter'',''String'',''Number'') } | ForEach-Object { $_.Content }) }; $h = @{}; $rest = @(); for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -ieq ''-Redact'') { $h[''Redact''] = $true } elseif ($a[$i] -ieq ''-OutputDir'' -and ($i + 1) -lt $a.Count) { $h[''OutputDir''] = $a[$i + 1]; $i++ } else { $rest += $a[$i] } }; if ($ps1) { & $ps1 @h }; Write-Host ''''; Read-Host ''Press Enter to close this window'' | Out-Null'; $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($c)); try { Start-Process -FilePath $env:CLERYC_PS -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand',$enc) -Verb RunAs -Wait -ErrorAction Stop | Out-Null; exit 0 } catch { Write-Host ('   Elevation cancelled or failed: ' + $_.Exception.Message) -ForegroundColor Yellow; exit 1 }"
if errorlevel 1 (
    echo.
    echo   Elevation did not happen. Running as Standard User instead ^(read-only^)...
    "%PSHOST%" -NoProfile -ExecutionPolicy Bypass -File "%PS1%" %ELEV_ARGS%
)
goto :end

:end
echo.
pause
endlocal
exit /b 0
