<#
.SYNOPSIS
    Automated VM Health, Component Store, Event Log, and Telemetry Audit Script
.DESCRIPTION
    Runs during FirstLogon inside the test VM to validate:
    1. DISM /Online /Cleanup-Image /ScanHealth
    2. sfc /scannow integrity
    3. Core Windows Shell / Settings / Service stability
    4. Packet Monitor (pktmon.exe) & DNS cache telemetry leak audit
    5. Critical Application/System Event Viewer errors
    Outputs results to C:\audit_result.log and shuts down the VM cleanly.
#>

$ErrorActionPreference = "Continue"
$LogFile = "C:\audit_result.log"
$PktEtl = "C:\net_audit.etl"
$PktTxt = "C:\net_audit.txt"

function Write-Log {
    param([string]$Message)
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$ts] $Message"
    Write-Output $line
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}

"=========================================================" | Out-File -FilePath $LogFile -Encoding UTF8
Write-Log "STARTING AUTOMATED WINSXS VM AUDIT"
Write-Log "OS Build: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"

# ---------------------------------------------------------
# 1. Start Packet Monitor (pktmon.exe) for Network Audit
# ---------------------------------------------------------
Write-Log "[1/5] Starting Packet Monitor (pktmon.exe) capture..."
pktmon.exe stop > $null 2>&1
if (Test-Path $PktEtl) { Remove-Item $PktEtl -Force }
pktmon.exe start --etw -p 0 -f $PktEtl > $null 2>&1

# Give background services 45 seconds to settle and attempt any startup telemetry calls
Write-Log "Waiting 45 seconds for background tasks & network probes..."
Start-Sleep -Seconds 45

# ---------------------------------------------------------
# 2. DISM Component Store Health Check
# ---------------------------------------------------------
Write-Log "[2/5] Running DISM /Online /Cleanup-Image /ScanHealth..."
$dismOut = dism.exe /English /Online /Cleanup-Image /ScanHealth 2>&1
$dismExit = $LASTEXITCODE
$dismText = $dismOut -join "`n"
Write-Log "DISM Exit Code: $dismExit"
if ($dismText -match "No component store corruption detected") {
    Write-Log "RESULT [DISM]: PASS - No component store corruption detected."
    $dismPass = $true
} else {
    Write-Log "RESULT [DISM]: FAIL - Corruption or unexpected output:"
    Write-Log $dismText
    $dismPass = $false
}

# ---------------------------------------------------------
# 3. System File Checker (sfc /scannow)
# ---------------------------------------------------------
Write-Log "[3/5] Running sfc /scannow..."
# sfc outputs UTF-16LE; normalize encoding
$sfcRaw = cmd.exe /c "sfc /scannow" 2>&1
$sfcExit = $LASTEXITCODE
$sfcText = ($sfcRaw | Out-String) -replace "`0", ""
Write-Log "SFC Exit Code: $sfcExit"
if ($sfcText -match "did not find any integrity violations" -or $sfcText -match "successfully repaired") {
    Write-Log "RESULT [SFC]: PASS - Integrity verified."
    $sfcPass = $true
} else {
    Write-Log "RESULT [SFC]: FAIL - Integrity violations detected:"
    Write-Log ($sfcText.Trim())
    $sfcPass = $false
}

# ---------------------------------------------------------
# 4. Core Shell & Critical Services Check
# ---------------------------------------------------------
Write-Log "[4/5] Verifying critical services and shell binaries..."
$criticalServices = @("RpcSs", "Dhcp", "Dnscache", "EventLog", "Schedule", "mpssvc", "Winmgmt", "ProfSvc")
$svcFailed = @()
foreach ($svc in $criticalServices) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($null -eq $s -or $s.Status -ne "Running") {
        $svcFailed += $svc
    }
}

$criticalFiles = @(
    "$env:SystemRoot\explorer.exe",
    "$env:SystemRoot\System32\cmd.exe",
    "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",
    "$env:SystemRoot\System32\dism.exe",
    "$env:SystemRoot\System32\mmc.exe"
)
$missingFiles = $criticalFiles | Where-Object { -not (Test-Path $_) }

if ($svcFailed.Count -eq 0 -and $missingFiles.Count -eq 0) {
    Write-Log "RESULT [CORE]: PASS - All critical services running and core binaries intact."
    $corePass = $true
} else {
    Write-Log "RESULT [CORE]: FAIL - Stopped Services: $($svcFailed -join ', ') | Missing Files: $($missingFiles -join ', ')"
    $corePass = $false
}

# ---------------------------------------------------------
# 5. Stop Packet Monitor & Audit DNS/Telemetry Leaks
# ---------------------------------------------------------
Write-Log "[5/5] Stopping pktmon and analyzing DNS & telemetry connections..."
pktmon.exe stop > $null 2>&1
if (Test-Path $PktEtl) {
    pktmon.exe etl2txt $PktEtl -o $PktTxt > $null 2>&1
}

$telemetryPatterns = @(
    "telemetry\.microsoft\.com",
    "vortex.*\.data\.microsoft\.com",
    "settings-win\.data\.microsoft\.com",
    "watson\.telemetry\.microsoft\.com",
    "events\.data\.microsoft\.com",
    "oca\.telemetry\.microsoft\.com",
    "sqm\.telemetry\.microsoft\.com",
    "compattel"
)

$dnsEntries = (Get-DnsClientCache -ErrorAction SilentlyContinue).Entry
$pktContent = if (Test-Path $PktTxt) { Get-Content $PktTxt -Raw -ErrorAction SilentlyContinue } else { "" }

$leaksFound = @()
foreach ($pat in $telemetryPatterns) {
    $dnsHits = $dnsEntries | Where-Object { $_ -match $pat }
    if ($dnsHits) { $leaksFound += $dnsHits }
    if ($pktContent -match $pat) { $leaksFound += "PKT_MATCH:$pat" }
}
$leaksFound = $leaksFound | Select-Object -Unique

if ($leaksFound.Count -eq 0) {
    Write-Log "RESULT [TELEMETRY]: PASS - Zero telemetry endpoints contacted."
} else {
    Write-Log "RESULT [TELEMETRY]: WARN - Telemetry domains detected (expected if disable_telemetry.cmd not yet applied): $($leaksFound -join ', ')"
}

# Check Critical Event Viewer Errors (Errors/Critical in last 10 mins)
$cutoff = (Get-Date).AddMinutes(-10)
$sysErrors = Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2; StartTime=$cutoff} -ErrorAction SilentlyContinue |
    Where-Object { $_.ProviderName -notmatch "DCOM|Time-Service|DnsClient" }
$appErrors = Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2; StartTime=$cutoff} -ErrorAction SilentlyContinue

Write-Log "Event Viewer Summary -> System Critical/Errors: $($sysErrors.Count) | Application Critical/Errors: $($appErrors.Count)"
foreach ($err in ($sysErrors + $appErrors | Select-Object -First 10)) {
    Write-Log "  [Event $($err.Id) - $($err.ProviderName)]: $($err.Message -replace '`r`n', ' ')"
}

# ---------------------------------------------------------
# Final Verdict
# ---------------------------------------------------------
Write-Log "========================================================="
if ($dismPass -and $sfcPass -and $corePass -and ($appErrors.Count -eq 0)) {
    Write-Log "OVERALL VERDICT: PASS"
} else {
    Write-Log "OVERALL VERDICT: FAIL"
}
Write-Log "========================================================="

# Ensure log flushes to disk before shutting down VM so host runner can extract it
Start-Sleep -Seconds 5
Stop-Computer -Force
