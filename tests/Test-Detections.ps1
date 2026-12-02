#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end detection test: runs the harmless red-threat simulator and fails if a monitor engine misses a red row.

.DESCRIPTION
    1. Starts tests\Simulate-RedThreats.ps1 (all scenarios by default). It writes what must be detected as JSON.
    2. Scans once with AntiHVNC.exe --report (the exe engine) and once with HvncEngine.ps1 (the PowerShell engine).
    3. Checks that every expected row is there, coloured SUSPICIOUS / Red, with the expected reason.
    4. Stops the simulator, which cleans everything up.

    Exit code 0 = every expectation met in every engine, 1 = something was missed, 2 = the test itself failed.
    Used by the "Detection test" job in .github\workflows\ci.yml; also runs on a developer PC (a hidden Edge window
    and a few test processes appear for about a minute).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1 -Engine Exe -Scenario HiddenDesktop,RatPorts
#>
[CmdletBinding()]
param(
    [string]$Exe,
    [ValidateSet('Both', 'Exe', 'PowerShell')][string]$Engine = 'Both',
    [string[]]$Scenario = 'All',
    # time for the scenarios to start before the scan (Edge to open; the screen-stream imitation needs 20 s of
    # steady upload before it counts)
    [ValidateRange(3, 120)][int]$WarmupSeconds = 28,
    # where the reports and the result summary go (kept for CI artifacts)
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $Exe) { $Exe = Join-Path $repo 'src\AntiHVNC\bin\Release\AntiHVNC.exe' }
if (-not $OutDir) { $OutDir = Join-Path $env:TEMP ('hvnc-detection-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$expectFile = Join-Path $OutDir 'expected.json'
$stopFile = Join-Path $OutDir 'stop.flag'
$utf8 = New-Object Text.UTF8Encoding($false)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# a reused -OutDir may still hold the previous run's files; a stale stop.flag would end the simulator at once
foreach ($f in $expectFile, $stopFile, (Join-Path $OutDir 'exe-report.csv'), (Join-Path $OutDir 'ps-engine.json')) {
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
}

function Write-Step([string]$t) { Write-Host ''; Write-Host "== $t" -ForegroundColor Cyan }

# Windows PowerShell's ConvertFrom-Json emits a JSON array as ONE pipeline object, so @(... | ConvertFrom-Json)
# would be a one-element array. -InputObject returns the array itself.
function Read-JsonArray([string]$path) {
    $a = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path, [Text.Encoding]::UTF8))
    return , @($a)
}

# ---------------------------------------------------------------- normalise one engine's rows
# Common shape: Category, Level (Red / Orange / Green / Gray), Program, Port, Reasons
function ConvertFrom-ExeReport([string]$csv) {
    foreach ($r in Import-Csv -LiteralPath $csv) {
        $level = switch ($r.Status) { 'SUSPICIOUS' { 'Red' } 'UNKNOWN' { 'Orange' } 'UNVERIFIED' { 'Gray' } default { 'Green' } }
        $port = 0
        if ($r.Service -match '^\s*(\d+)') { $port = [int]$Matches[1] }
        [pscustomobject]@{ Category = $r.Category; Level = $level; Program = $r.Program; Port = $port; Reasons = $r.AllReasons }
    }
}

function Invoke-PowerShellEngine([string]$outJson) {
    # separate process: the engine compiles helper types and keeps script state
    $code = @"
`$ErrorActionPreference = 'Stop'
. '$((Join-Path $repo 'HvncEngine.ps1').Replace("'", "''"))'
`$null = Invoke-HvncScan
`$s = Invoke-HvncScan
`$rows = foreach (`$i in @(@(`$s.Desktops) + @(`$s.Processes) + @(`$s.Connections) + @(`$s.Startup))) {
    [pscustomobject]@{ Category = `$i.Category; Level = `$i.Level; Program = `$i.Process; Port = [int]`$i.Port; Reasons = [string]`$i.Reasons }
}
[IO.File]::WriteAllText('$($outJson.Replace("'", "''"))', (ConvertTo-Json -InputObject @(`$rows) -Depth 3), (New-Object Text.UTF8Encoding(`$false)))
"@
    $scriptFile = Join-Path $OutDir 'run-ps-engine.ps1'
    [IO.File]::WriteAllText($scriptFile, $code, $utf8)
    $p = Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$scriptFile`"") `
        -NoNewWindow -Wait -PassThru -RedirectStandardError (Join-Path $OutDir 'ps-engine.err.txt')
    if ($p.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $outJson)) {
        throw "PowerShell engine failed (exit $($p.ExitCode)): $(Get-Content (Join-Path $OutDir 'ps-engine.err.txt') -Raw)"
    }
    return , (Read-JsonArray $outJson)
}

# ---------------------------------------------------------------- compare
function Test-Expectations([string]$engineName, [string]$engineKey, $rows, $expected) {
    $failed = 0
    # some checks exist only in the exe (e.g. the process-start watcher): skip them for the other engine
    $expected = @($expected | Where-Object { -not $_.engines -or (($_.engines -split ',') -contains $engineKey) })
    # some need Administrator (e.g. upload counters): skip them when this test does not run elevated
    $skipped = @($expected | Where-Object { $_.adminOnly -and -not $isAdmin })
    foreach ($e in $skipped) { Write-Host ("  SKIP  {0,-13} {1} (needs Administrator)" -f $e.scenario, $e.reason) -ForegroundColor DarkGray }
    $expected = @($expected | Where-Object { -not ($_.adminOnly -and -not $isAdmin) })
    foreach ($e in $expected) {
        $cands = @($rows | Where-Object {
                $_.Category -eq $e.category -and $_.Program -eq $e.program -and ($e.port -eq 0 -or $_.Port -eq $e.port)
            })
        $hit = $cands | Where-Object { $_.Level -eq 'Red' -and $_.Reasons -match $e.reason } | Select-Object -First 1
        $label = "{0,-13} {1,-10} {2,-15} {3}" -f $e.scenario, $e.category, ($e.program + $(if ($e.port) { ":$($e.port)" })), $e.reason
        if ($hit) { Write-Host "  PASS  $label" -ForegroundColor Green }
        else {
            $failed++
            $why = if ($cands.Count -eq 0) { 'no such row' } else { 'row found but ' + (($cands | ForEach-Object { "level=$($_.Level)" }) -join ', ') + ' / reason not matched' }
            Write-Host "  FAIL  $label  ($why)" -ForegroundColor Red
        }
    }
    "{0}: {1} of {2} expectations met" -f $engineName, ($expected.Count - $failed), $expected.Count | Write-Host
    return $failed
}

# ---------------------------------------------------------------- run
$sim = $null
$exitCode = 2
try {
    if ($Engine -ne 'PowerShell' -and -not (Test-Path -LiteralPath $Exe)) { throw "AntiHVNC.exe not found: $Exe (build first)" }

    # The exe watches process starts from before the simulator runs, so it also sees programs that only live
    # for a moment (ShortLivedLauncher). It scans when we create <report>.scan-now.
    $csv = Join-Path $OutDir 'exe-report.csv'
    $exeRun = $null
    if ($Engine -ne 'PowerShell') {
        Remove-Item -LiteralPath "$csv.scan-now" -Force -ErrorAction SilentlyContinue
        Write-Step 'Exe engine: watching process starts (AntiHVNC.exe --report --watch-seconds)'
        # --watch-uploads: the screen-streaming check is opt-in; --count-loopback-uploads: the simulator's stream goes
        # over loopback, which the monitor normally ignores
        $exeRun = Start-Process -FilePath $Exe -ArgumentList @('--report', "`"$csv`"", '--watch-seconds', '600', '--watch-uploads', '--count-loopback-uploads') -PassThru
        Start-Sleep -Seconds 3
    }

    Write-Step "Starting the simulator: $($Scenario -join ', ')"
    $simArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $PSScriptRoot 'Simulate-RedThreats.ps1')`"",
        '-Scenario', ($Scenario -join ','), '-Seconds', '900', '-ExpectFile', "`"$expectFile`"", '-StopFile', "`"$stopFile`"")
    $sim = Start-Process powershell.exe -ArgumentList $simArgs -NoNewWindow -PassThru `
        -RedirectStandardOutput (Join-Path $OutDir 'simulator.out.txt') -RedirectStandardError (Join-Path $OutDir 'simulator.err.txt')

    $deadline = (Get-Date).AddSeconds(120)
    while (-not (Test-Path -LiteralPath $expectFile)) {
        if ($sim.HasExited) { throw "Simulator exited early: $(Get-Content (Join-Path $OutDir 'simulator.err.txt') -Raw)" }
        if ((Get-Date) -gt $deadline) { throw 'Simulator did not start its scenarios within 2 minutes' }
        Start-Sleep -Milliseconds 500
    }
    $expected = Read-JsonArray $expectFile
    Write-Host "  $($expected.Count) expected red rows; waiting $WarmupSeconds s for everything to start"
    Start-Sleep -Seconds $WarmupSeconds

    $failed = 0
    if ($exeRun) {
        Write-Step 'Exe engine (AntiHVNC.exe --report)'
        [IO.File]::WriteAllText("$csv.scan-now", 'go', $utf8)
        if (-not $exeRun.WaitForExit(180000)) { try { $exeRun.Kill() } catch {}; throw 'AntiHVNC.exe --report did not finish within 3 minutes' }
        Write-Host "  exit code $($exeRun.ExitCode) (2 = red expected)"
        if ($exeRun.ExitCode -eq 3 -or -not (Test-Path -LiteralPath $csv)) { throw "AntiHVNC.exe --report failed (exit $($exeRun.ExitCode))" }
        $failed += Test-Expectations 'Exe engine' 'exe' @(ConvertFrom-ExeReport $csv) $expected
        if ($exeRun.ExitCode -ne 2) { Write-Host '  FAIL  overall result is not red' -ForegroundColor Red; $failed++ }
    }
    if ($Engine -ne 'Exe') {
        Write-Step 'PowerShell engine (HvncEngine.ps1)'
        $failed += Test-Expectations 'PowerShell engine' 'ps' (Invoke-PowerShellEngine (Join-Path $OutDir 'ps-engine.json')) $expected
    }

    $exitCode = if ($failed -eq 0) { 0 } else { 1 }
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 2
}
finally {
    if ($exeRun -and -not $exeRun.HasExited) { try { $exeRun.Kill() } catch {} }
    if ($sim) {
        Write-Step 'Stopping the simulator (clean-up)'
        [IO.File]::WriteAllText($stopFile, 'stop', $utf8)
        if (-not $sim.WaitForExit(90000)) { Write-Host '  simulator did not stop in time - killing it'; try { $sim.Kill() } catch {} }
        Get-Content (Join-Path $OutDir 'simulator.out.txt') -Tail 3 -ErrorAction SilentlyContinue | ForEach-Object { "  $_" }
    }
}

Write-Host ''
switch ($exitCode) {
    0 { Write-Host 'DETECTION TEST PASSED' -ForegroundColor Green }
    1 { Write-Host 'DETECTION TEST FAILED: a red sign was missed (see FAIL lines above)' -ForegroundColor Red }
    default { Write-Host 'DETECTION TEST ERROR: the test could not run' -ForegroundColor Red }
}
Write-Host "Reports: $OutDir"
exit $exitCode
