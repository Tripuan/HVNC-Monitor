# HVNC Monitor

Windows monitor that detects HVNC (hidden desktops used by malware) and suspicious connections.
Background, the check-to-article mapping table and the red-threat test scenarios: `HVNC-notes.md`.
Contributor rules: `CONTRIBUTING.md`.

## Layout

- `src/AntiHVNC/`: the C# WPF app (`AntiHVNC.exe`). `Engine.cs` = all checks, `Native.cs` = Win32 P/Invoke,
  `ThreatIntel.cs` = threat data (download + matching of known C2 servers/domains, MalwareBazaar file
  fingerprints and LOLDrivers driver fingerprints), `ProcessStartWatcher.cs` = 30-minute history of process starts
  (short-lived loaders, parents that already exited), `UploadMonitor.cs` = per-program upload rates from TCP byte
  counters (screen streaming; opt-in in Settings, Administrator only), `Startup.cs` = startup entries (Run keys, Startup
  folders, scheduled tasks, services; read-only), `History.cs` = alert history (`logs/alerts.jsonl`) and the optional
  Windows Event Log output, `MainWindow.xaml(.cs)` = UI, `Program.cs` = CLI options.
- `HvncEngine.ps1` / `HvncMonitorUI.ps1` / `HvncMonitor.ps1`: the original PowerShell version of the same checks
  (fallback and console mode). The threat-data checks (C2 servers, malware files, drivers), the process-start history,
  the memory scan, the screen-streaming check, Block network and the alert history / Event Log output exist only in
  the exe.
- `tests/AntiHVNC.Tests/`: xUnit tests. `tests/Simulate-RedThreats.ps1`: safe imitation of HVNC signs.
- `tools/Build-ThreatIntel.ps1`: builds `intel.json` for the daily `threat-intel.yml` workflow (ThreatFox, Feodo
  Tracker, MalwareBazaar, LOLDrivers). Runs under Windows PowerShell 5.1. Test it on a branch with the workflow's
  **publish** switch off.

## Commands

```powershell
dotnet build AntiHVNC.sln -c Release -warnaserror   # exactly as CI; warnings fail the build
dotnet test AntiHVNC.sln -c Release --no-build
.\build.cmd                                          # builds and copies AntiHVNC.exe to the repo root
src\AntiHVNC\bin\Release\AntiHVNC.exe --report r.csv # one scan, no window; exit 0 green / 1 orange / 2 red / 3 error
powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1   # simulator + both engines, ~30 s (CI job "Detection test")
```

PowerShell lint (CI fails on errors): `Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error`.
Only Windows PowerShell 5.1 is installed locally (no `pwsh`).

## Hard rules

- **Target .NET Framework 4.8, no NuGet packages in the app.** The exe must run on a clean Windows 10/11 PC.
  Framework `<Reference>`s are fine; the test project may use packages.
- **Read-only and offline by default.** No network calls and no system changes, except user-initiated actions
  (End process, VirusTotal lookup in the browser, trust list, Update threat data, the Start with Windows scheduled task
  in Settings, the daily automatic threat-data update once the user turns it on in Settings, the TCP byte counters
  of the screen-streaming check once the user turns it on in Settings (turned off again on exit), and Block network: an
  outbound Windows Firewall rule per program, after a confirmation, removable in Settings; and the Windows Event Log
  source "HVNC Monitor", registered only when the user turns on Event Log output in Settings and removed when they
  turn it off). Network code lives only in
  `ThreatIntel.cs`; the scheduled task only in `StartupTask.cs`; the byte counters only in `UploadMonitor.cs`; firewall
  rules only in `Firewall.cs` (group "HVNC Monitor"; it never touches other rules); the Event Log only in `History.cs`.
  A new system change or network use must also be listed in `CODE_SIGNING.md` (the code signing policy).
- **P/Invoke:** `W` (Unicode) functions, `SafeHandle` for handles, check every return value.
- **Colours:** Red only for strong HVNC signs; Orange for "unusual, check it"; Green / Gray for explanations.
  Every reason is a plain-words sentence the user can understand.
- **Keep both engines in step.** A changed or new check updates `Engine.cs`, `HvncEngine.ps1` (unless exe-only),
  a test in `tests/AntiHVNC.Tests`, and the mapping table in `HVNC-notes.md`. Use `/new-detection` for this.
- Changes to `Engine.cs` or `Native.cs` need tests.
- Don't edit generated or local files: `AntiHVNC.exe`, `intel.json*`, `trusted.json`, `settings.json`, `logs/`, `bin/`, `obj/`
  (a PreToolUse hook blocks this).

## Git

`main` is protected: work on a branch, open a PR. PRs are squash-merged, so the PR title is the commit message,
written in the imperative ("Detect X", "Fix Y"). Releases are `vX.Y.Z` tags pushed by maintainers.

## Claude Code setup in this repo

- Hooks (`.claude/settings.json`): project-rule guard before edits; PSScriptAnalyzer after `.ps1` edits.
- Agents: `engine-parity-reviewer` (C# vs PowerShell vs notes table), `detection-safety-reviewer` (pre-PR rules check).
- MCP: `microsoft-learn` for Win32 / .NET Framework docs: look up P/Invoke signatures there, not from memory.
  If you have the (personal, not in this repo) `dotnet-pinvoke` skill installed, use it for interop work too.
