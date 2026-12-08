@echo off
setlocal

if exist "C:\smoke-test.ps1" (
    schtasks.exe /Create /TN "WinSlimSmokeTest" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\smoke-test.ps1" /SC ONSTART /RU SYSTEM /RL HIGHEST /F >nul 2>&1
)

exit /b 0
