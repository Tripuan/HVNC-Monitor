# Contributing to HVNC Monitor

Thanks for helping. Bug reports, false-positive reports, new detections and documentation fixes are all welcome.

## Before you start

- For anything larger than a small fix, open an issue first so we can agree on the approach.
- **Security problems in the monitor itself** are not reported in public issues: see [SECURITY.md](SECURITY.md).
- Never attach real malware samples. Describe the behaviour, or give a hash and a public analysis link.

## Development setup

Windows 10 / 11 with the [.NET SDK](https://dotnet.microsoft.com/download) (any recent version).

```powershell
git clone https://github.com/Tripuan/HVNC-Monitor.git
cd HVNC-Monitor
dotnet test AntiHVNC.sln -c Release
.\build.cmd                      # builds AntiHVNC.exe into the repo root
```

To see red alerts without malware: start the monitor, then run `tests\Run red-threat test.cmd`.

## Making a change

1. Fork the repository (or create a branch if you have write access): `git switch -c fix/short-description`.
2. Keep each pull request to one topic.
3. Add or update tests in `tests\AntiHVNC.Tests` for any change to `Engine.cs` or `Native.cs`.
4. Build with warnings as errors and run the tests, exactly as CI does:
   ```powershell
   dotnet build AntiHVNC.sln -c Release -warnaserror
   dotnet test AntiHVNC.sln -c Release --no-build
   powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1   # simulator + both engines, ~30 s
   ```
5. If you change a check, update the mapping table in [HVNC-notes.md](HVNC-notes.md) and, where relevant,
   the PowerShell version (`HvncEngine.ps1`) so both stay in step.
6. Open a pull request and fill in the template.

## Rules for `main`

- `main` only changes through pull requests. Direct pushes and force-pushes are blocked.
- The **Build and test**, **Detection test** and **PowerShell lint** checks must pass, and the branch must be up to date with `main`.
- All review conversations must be resolved before merging.
- Pull requests are **squash-merged**, so the PR title becomes the commit message. Write it in the imperative:
  "Detect X", "Fix Y", "Update Z".

## Coding guidelines

- C# targets .NET Framework 4.8 so the exe runs on every Windows 10 / 11 PC without installing anything.
  Don't add NuGet dependencies to the app.
- P/Invoke: use the `W` (Unicode) functions, `SafeHandle` for handles, and check every return value.
- The monitor must stay **read-only and offline** by default: no network calls, no changes to the system,
  except the user-initiated actions (End process, VirusTotal lookup in the browser, trust list, Update threat data,
  and the Start with Windows scheduled task, which is created and removed only from Settings; the daily automatic
  threat-data update runs only after the user turns it on in Settings, and so do the TCP byte counters of the
  screen-streaming check, which the monitor turns off again when it stops; Block network adds an outbound Windows
  Firewall rule for one program after a confirmation, and Settings > Blocked programs removes it).
  Every such change must also be listed, with how to undo it, in [CODE_SIGNING.md](CODE_SIGNING.md) (the code signing
  policy that SignPath Foundation requires).
  Firewall rules live only in `src/AntiHVNC/Firewall.cs`, in the group "HVNC Monitor"; other rules are never touched.
  The Windows Event Log source "HVNC Monitor" is registered only when the user turns on Event Log output in Settings
  (and removed when they turn it off); that code lives only in `src/AntiHVNC/History.cs`. Deleting the exe leaves a registered source behind: turn the
  option off first.
  All network code lives in `src/AntiHVNC/ThreatIntel.cs`.
- A new detection should explain itself in plain words in the row's reason text, and choose its colour
  carefully: **Red** only for strong HVNC signs, **Orange** for "unusual, check it".

## Releases

Maintainers publish a release by pushing a `vX.Y.Z` tag. Only maintainers can create version tags.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
