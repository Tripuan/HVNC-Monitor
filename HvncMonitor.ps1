#requires -Version 5.1
<#
.SYNOPSIS
    Console version of the Anti-HVNC monitor (same engine as the window, HvncMonitorUI.ps1).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\HvncMonitor.ps1            # watch continuously
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\HvncMonitor.ps1 -Once      # one check, summary + tables
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\HvncMonitor.ps1 -AlertsOnly
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3600)][int]$IntervalSeconds = 3,
    [switch]$Once,
    [switch]$AlertsOnly
)

. (Join-Path $PSScriptRoot 'HvncEngine.ps1')

$colors = @{ Red = 'Red'; Orange = 'Yellow'; Green = 'Green'; Gray = 'Gray' }

function Show-Events($Snap) {
    foreach ($e in $Snap.Events) {
        if ($AlertsOnly -and $e.Level -ne 'Red' -and $e.Level -ne 'Orange') { continue }
        Write-Host ('{0} [{1,-10}] {2}' -f $e.TimeText, $e.LevelText, $e.Message) -ForegroundColor $colors[$e.Level]
    }
}

Write-Host ''
Write-Host '=== Anti-HVNC monitor (console) ===' -ForegroundColor Cyan
Write-Host 'First scan checks every running program and can take up to a minute...' -ForegroundColor DarkGray
$snap = Invoke-HvncScan
Show-Events $snap

if ($Once) {
    Write-Host ''
    Write-Host $snap.Headline -ForegroundColor $colors[$snap.Health]
    Write-Host $snap.Subline
    Write-Host ''
    Write-Host 'Network (443 and remote-access ports):' -ForegroundColor Cyan
    $snap.Connections | Sort-Object LevelRank, Process |
        Format-Table @{ n = 'Status'; e = { $_.LevelText } }, Process, @{ n = 'PID'; e = { $_.Pid } }, Direction,
                     @{ n = 'Port'; e = { $_.ServiceText } }, Remote, @{ n = '#'; e = { $_.CountText } }, RemoteHost, Signer -AutoSize |
        Out-String -Width 220 | Write-Host
    $bad = @($snap.Processes + $snap.Desktops | Where-Object { $_.Level -eq 'Red' -or $_.Level -eq 'Orange' } | Sort-Object LevelRank, Process)
    if ($bad.Count) {
        Write-Host 'Programs / desktops that need a look:' -ForegroundColor Cyan
        $bad | Format-Table @{ n = 'Status'; e = { $_.LevelText } }, Process, @{ n = 'PID'; e = { $_.PidText } }, Summary -AutoSize -Wrap |
            Out-String -Width 220 | Write-Host
    }
    Write-Host ("Log folder: {0}" -f $script:HE.LogDir) -ForegroundColor DarkGray
    return
}

Write-Host ("Watching every {0} s. Press Ctrl+C to stop. {1}" -f $IntervalSeconds, $snap.Headline) -ForegroundColor $colors[$snap.Health]
while ($true) {
    Start-Sleep -Seconds $IntervalSeconds
    Show-Events (Invoke-HvncScan)
}
