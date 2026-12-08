@echo off
setlocal

REM Register a startup Scheduled Task running as SYSTEM so smoke-test.ps1 runs on every boot
if exist "C:\smoke-test.ps1" (
    schtasks.exe /Create /TN "WinSlimSmokeTest" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\smoke-test.ps1" /SC ONSTART /RU SYSTEM /RL HIGHEST /F >nul 2>&1
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\smoke-test.ps1"
)

exit /b 0
