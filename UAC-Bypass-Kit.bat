@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1
title UAC Bypass Kit :: windows lab / red team
color 0F

rem ------------------------------------------------------------------
rem  UAC Bypass Kit - launcher
rem
rem  This batch file is only a shim. It locates a 64-bit PowerShell and
rem  hands everything over to core\engine.ps1. PowerShell is used because
rem  the COM method needs a real 64-bit host and because the console
rem  colours / logging are far cleaner than pure batch.
rem ------------------------------------------------------------------

set "KIT=%~dp0"
if "%KIT:~-1%"=="\" set "KIT=%KIT:~0,-1%"

rem Prefer the 64-bit PowerShell explicitly. Do not use Sysnative: we are
rem launched from a 64-bit cmd, so System32 is already the 64-bit view.
set "PSX=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PSX%" set "PSX=powershell.exe"

if not exist "%KIT%\core\engine.ps1" (
    echo.
    echo   [X] core\engine.ps1 not found next to this .bat
    echo       Expected: %KIT%\core\engine.ps1
    echo.
    pause
    exit /b 2
)

set "PAUSE_AT_END=1"
for %%A in (%*) do (
    if /i "%%~A"=="-Quiet" set "PAUSE_AT_END=0"
)

"%PSX%" -NoProfile -NoLogo -ExecutionPolicy Bypass -File "%KIT%\core\engine.ps1" %*
set "RC=%ERRORLEVEL%"

if "%PAUSE_AT_END%"=="1" (
    echo.
    pause
)
exit /b %RC%
