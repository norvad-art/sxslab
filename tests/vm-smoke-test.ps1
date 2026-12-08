$ErrorActionPreference = "SilentlyContinue"
$resultPath = "C:\test-result.txt"
$triggerPath = "C:\run-smoke-test.flag"

# Only execute when explicitly armed by the runner (prevents unintended shutdowns)
if (-not (Test-Path $triggerPath)) {
    exit 0
}

Remove-Item -Path $triggerPath -Force -ErrorAction SilentlyContinue

# Give core Windows services and Explorer shell time to finish initializing after ONSTART
Start-Sleep -Seconds 15

$failures = New-Object System.Collections.Generic.List[string]

# 1. Verify essential Windows services are Running
$criticalServices = @(
    "RpcSs",          # Remote Procedure Call
    "DcomLaunch",     # DCOM Server Process Launcher
    "EventLog",       # Windows Event Log
    "PlugPlay",       # Plug and Play
    "ProfSvc",        # User Profile Service
    "LanmanWorkstation", # Workstation / SMB
    "nsi",            # Network Store Interface
    "Dhcp",           # DHCP Client
    "Schedule",       # Task Scheduler
    "TrustedInstaller" # Windows Modules Installer (Servicing stack integrity)
)

foreach ($svcName in $criticalServices) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if (-not $svc) {
        $failures.Add("Missing critical service: $svcName")
    } elseif ($svc.Status -ne "Running") {
        # Attempt to start on-demand services like TrustedInstaller before failing
        Start-Service -Name $svcName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        $svc.Refresh()
        if ($svc.Status -ne "Running") {
            $failures.Add("Service not running: $svcName (State: $($svc.Status))")
        }
    }
}

# 2. Verify core desktop / session processes exist
$criticalProcesses = @("winlogon", "csrss", "lsass", "services")
foreach ($procName in $criticalProcesses) {
    if (-not (Get-Process -Name $procName -ErrorAction SilentlyContinue)) {
        $failures.Add("Missing critical process: $procName")
    }
}

# 3. Verify no BSOD crash dumps were generated
if ((Test-Path "C:\Windows\MEMORY.DMP") -or (Get-ChildItem "C:\Windows\Minidump\*.dmp" -ErrorAction SilentlyContinue)) {
    $failures.Add("BSOD crash dump detected")
}

# 4. Verify CBS / Servicing registry structure is still intact
if (-not (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages")) {
    $failures.Add("CBS registry tree corrupted or missing")
}

# 5. Write deterministic PASS or FAIL report
if ($failures.Count -eq 0) {
    "PASS" | Set-Content -Path $resultPath -Encoding UTF8 -Force
} else {
    $report = @("FAIL") + $failures
    $report | Set-Content -Path $resultPath -Encoding UTF8 -Force
}

# Flush filesystem buffers before powering off
[System.IO.File]::OpenRead($resultPath).Close()
Start-Sleep -Seconds 2

shutdown.exe /s /t 0 /f
