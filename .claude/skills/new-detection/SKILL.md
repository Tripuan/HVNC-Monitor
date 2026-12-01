---
name: new-detection
description: Add or change an HVNC detection in both engines (Engine.cs and HvncEngine.ps1), with a test and the HVNC-notes.md mapping-table row
disable-model-invocation: true
argument-hint: <what to detect, e.g. "browser started with --load-extension from Temp">
---

# New detection: $ARGUMENTS

Work through these steps in order. Don't skip one silently: if a step doesn't apply, say why.

## 1. Decide the check

- What exactly is observed (process field, desktop, connection, loaded module)? Which existing data in
  `Engine.cs` already provides it (`ProcStatic`, `GetDesktops`, connections, `_modules`)? Prefer reusing it
  over a new Win32 call.
- **Colour.** Red only for a strong HVNC sign that a normal PC almost never shows. Orange for "unusual, check it".
  Think about false positives on a normal machine: browsers, Electron apps, WebView2, Store apps, sandboxes,
  admin tools. Name them in your plan and say how the check avoids them.
- **Reason text.** One plain-words sentence, in the style of the existing `new Reason(...)` lines in `Engine.cs`.
  Say what was seen and why it matters.
- It must stay read-only and offline. No new network calls, no changes to the system.

State this plan briefly before you write any code.

## 2. C# (`src/AntiHVNC/Engine.cs`, plus `Native.cs` if a new Win32 call is unavoidable)

- Follow the existing structure: static per-process checks in `GetStatic`, cross-process checks in the scan,
  desktop checks in `GetDesktops`.
- New P/Invoke: use `W` functions and `SafeHandle`, and check every return value. Look up signatures with the
  `microsoft-learn` MCP server, not from memory. If the `dotnet-pinvoke` skill is installed, follow it as well.
- No NuGet packages. Targets .NET Framework 4.8.

## 3. Test (`tests/AntiHVNC.Tests/EngineTests.cs`)

- Add a test for the new logic: a pure helper or regex test where possible, plus a negative case showing
  that a normal process is not flagged.

## 4. PowerShell (`HvncEngine.ps1`)

- Mirror the check with the same colour, threshold and reason text (`Add-HvncReason`, `Get-HvncProcStatic`,
  `Get-HvncDesktops`, `Invoke-HvncScan`). If it is deliberately exe-only, say so in the notes table as
  "(exe only)".

## 5. Notes table (`HVNC-notes.md`, section "How each point maps to the tool")

- Add or update the row: article point → check → colour. If the check is from general knowledge, not the
  article, say so in the text below the table.
- If `tests/Simulate-RedThreats.ps1` can safely imitate it, add a scenario with `Add-Expect` lines (what must turn
  red, with a reason regex) and a row to the "Testing the red alerts" table. `tests/Test-Detections.ps1` and the CI
  "Detection test" job then check it in both engines automatically. Never use real malware.

## 6. Verify

```powershell
dotnet build AntiHVNC.sln -c Release -warnaserror
dotnet test AntiHVNC.sln -c Release --no-build
src\AntiHVNC\bin\Release\AntiHVNC.exe --report "$env:TEMP\r.csv"
powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1
```

Check the report on this PC for unexpected rows caused by the new check (false positives). Then run the
`engine-parity-reviewer` agent and fix any mismatch it reports.

Finish with a short summary and an imperative PR title ("Detect …").
