# ==============================================================================
# vm_audit.ps1 - Automated Headless VM Integrity, App Simulation & Telemetry Audit
# ==============================================================================
$ErrorActionPreference = "Continue"
$logPath = "C:\audit_result.log"
$resPath = "C:\test-result.txt"
$etlPath = "C:\net_audit.etl"
$txtPath = "C:\net_audit.txt"

$failures = @()
$report = New-Object System.Collections.Generic.List[string]

function Log-Line([string]$text) {
    $ts = (Get-Date).ToString("HH:mm:ss")
    $line = "[$ts] $text"
    $report.Add($line)
    Write-Host $line
}

Log-Line "=========================================================="
Log-Line "STARTING HEADLESS VM SYSTEM & TELEMETRY AUDIT"
Log-Line "=========================================================="

# ------------------------------------------------------------------------------
# 1. Start Native Packet Capture (pktmon.exe) & Stimulate Telemetry/Apps
# ------------------------------------------------------------------------------
Log-Line "[1/5] Starting pktmon packet capture..."
pktmon stop 2>$null | Out-Null
Remove-Item $etlPath, $txtPath -Force -ErrorAction SilentlyContinue
pktmon start --etw -p 0 -f $etlPath | Out-Null

Log-Line "[1B] Simulating desktop usage & triggering scheduled telemetry tasks..."
$appsToLaunch = @("explorer.exe", "notepad.exe", "taskmgr.exe")
foreach ($app in $appsToLaunch) {
    try { Start-Process $app -ErrorAction SilentlyContinue } catch {}
}

$settingsUris = @("ms-settings:privacy", "ms-settings:windowsupdate", "ms-settings:network-status")
foreach ($uri in $settingsUris) {
    try { Start-Process $uri -ErrorAction SilentlyContinue } catch {}
    Start-Sleep -Seconds 3
}

$telemetryTasks = @(
    "\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
    "\Microsoft\Windows\Application Experience\ProgramDataUpdater",
    "\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
    "\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
    "\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
    "\Microsoft\Windows\Device Information\Device"
)
foreach ($taskPath in $telemetryTasks) {
    schtasks.exe /Run /TN "$taskPath" 2>$null | Out-Null
}

try {
    $dnsTest = Resolve-DnsName -Name "network-test.debian.org" -ErrorAction Stop
} catch {
    Log-Line "WARN: Outbound DNS resolution failed (check if TCP/IP or DNS was broken)."
}

Log-Line "Waiting 30 seconds for background network/telemetry activity..."
Start-Sleep -Seconds 30

Get-Process notepad, taskmgr, SystemSettings -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

pktmon stop | Out-Null
if (Test-Path $etlPath) {
    pktmon etl2txt $etlPath -o $txtPath | Out-Null
}

$blockedPatterns = @(
    'vortex.*\.data\.microsoft\.com',
    '.*\.events\.data\.microsoft\.com',
    'settings-win\.data\.microsoft\.com',
    'settings\.data\.microsoft\.com',
    '.*\.telemetry\.microsoft\.com',
    'watson\.telemetry\.microsoft\.com',
    'oca\.telemetry\.microsoft\.com',
    'sqm\.telemetry\.microsoft\.com',
    'compatexchange.*\.trafficmanager\.net',
    'ceuswatcab.*\.blob\.core\.windows\.net',
    'wer\.microsoft\.com',
    '.*\.watson\.microsoft\.com',
    '.*\.notify\.windows\.com',
    '.*\.wns\.windows\.com',
    '.*\.activity\.windows\.com',
    'cdp\.cloud\.microsoft',
    '.*\.delivery\.mp\.microsoft\.com',
    '.*\.do\.dsp\.mp\.microsoft\.com',
    'arc\.msn\.com',
    'ris\.api\.iris\.microsoft\.com',
    '.*\.msftconnecttest\.com',
    '.*\.msftncsi\.com',
    'time\.windows\.com'
)

$leaksFound = @()
$dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue
$resolvedDomains = @()

if ($dnsCache) {
    foreach ($entry in $dnsCache) {
        $resolvedDomains += $entry.Entry
        foreach ($pat in $blockedPatterns) {
            if ($entry.Entry -match $pat) {
                $leaksFound += "DNS Cache Hit: $($entry.Entry)"
            }
        }
    }
}

if (Test-Path $txtPath) {
    $pktContent = Get-Content $txtPath -Raw -ErrorAction SilentlyContinue
    if ($pktContent) {
        foreach ($pat in $blockedPatterns) {
            if ($pktContent -match $pat) {
                $leaksFound += "Packet Capture Match: $pat"
            }
        }
    }
}

$leaksFound = $leaksFound | Select-Object -Unique
if ($leaksFound.Count -gt 0) {
    Log-Line "INFO: Telemetry endpoints contacted:"
    foreach ($leak in $leaksFound) { Log-Line "   -> $leak" }
} else {
    Log-Line "PASS: Zero Microsoft telemetry endpoints detected in DNS/packet capture!"
}

$uniqueDomains = $resolvedDomains | Select-Object -Unique
if ($uniqueDomains.Count -gt 0) {
    Log-Line "All Resolved Domains During Audit: $($uniqueDomains -join ', ')"
}

# ------------------------------------------------------------------------------
# 2. Component Store Integrity Check (Informational Only for Non-DISM Stripping)
# ------------------------------------------------------------------------------
Log-Line "[2/5] Running DISM /Online /Cleanup-Image /CheckHealth (informational)..."
$dismOut = dism.exe /English /Online /Cleanup-Image /CheckHealth 2>&1 | Out-String
Log-Line "INFO: DISM /CheckHealth ExitCode=$($LASTEXITCODE): $($dismOut.Trim())"

# ------------------------------------------------------------------------------
# 3. Core Services & Desktop Binaries Check
# ------------------------------------------------------------------------------
Log-Line "[3/5] Verifying critical core services & desktop binaries..."
$coreServices = @("RpcSs", "Dhcp", "Dnscache", "EventLog", "Schedule", "mpssvc", "Winmgmt", "ProfSvc")
foreach ($svc in $coreServices) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -ne "Running") {
        $failures += "Core service '$svc' missing or not running"
        Log-Line "FAIL: Core service '$svc' is missing or stopped!"
    }
}

$coreFiles = @(
    "$env:SystemRoot\explorer.exe",
    "$env:SystemRoot\System32\dism.exe",
    "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",
    "$env:SystemRoot\System32\cmd.exe"
)
foreach ($f in $coreFiles) {
    if (-not (Test-Path $f)) {
        $failures += "Core binary missing: $f"
        Log-Line "FAIL: Core binary missing: $f"
    }
}
Log-Line "Core services & binary check completed."

# ------------------------------------------------------------------------------
# 4. Event Viewer Critical & Application Crash Check
# ------------------------------------------------------------------------------
Log-Line "[4/5] Scanning System & Application Event Logs for critical crashes..."
$critEvents = Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2} -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in @(1000, 1001, 1002, 7000, 7001, 7023, 7024, 7031, 7034, 41) }

if ($critEvents) {
    foreach ($ev in $critEvents) {
        $msgShort = ($ev.Message -split "`r?`n")[0]
        Log-Line "WARN/ERR Event ID $($ev.Id) ($($ev.ProviderName)): $msgShort"
        if ($ev.Id -in @(1000, 7000, 7023, 7024)) {
            $failures += "Critical crash/service error Event ID $($ev.Id): $msgShort"
        }
    }
} else {
    Log-Line "PASS: Zero critical boot/service crash events found."
}

# ------------------------------------------------------------------------------
# 5. Final Verdict & Shutdown
# ------------------------------------------------------------------------------
Log-Line "=========================================================="
if ($failures.Count -eq 0) {
    Log-Line "OVERALL VERDICT: PASS"
    "PASS" | Set-Content -Path $resPath -Encoding ASCII -Force
} else {
    Log-Line "OVERALL VERDICT: FAIL ($($failures.Count) issue(s) detected)"
    foreach ($f in $failures) {
        Log-Line " - $f"
    }
    ($report -join "`r`n") | Set-Content -Path $resPath -Encoding UTF8 -Force
}
Log-Line "=========================================================="

$report | Set-Content -Path $logPath -Encoding UTF8 -Force
Start-Sleep -Seconds 3
Stop-Computer -Force
