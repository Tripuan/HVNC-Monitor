## What and why

<!-- What does this change, and why? Link the issue: "Fixes #123". -->

## Type

- [ ] Bug fix
- [ ] New or changed detection
- [ ] UI
- [ ] Docs / CI / maintenance

## Checklist

- [ ] `dotnet build AntiHVNC.sln -c Release -warnaserror` and `dotnet test AntiHVNC.sln -c Release` pass locally
- [ ] Tests added or updated for changes in `Engine.cs` / `Native.cs`
- [ ] Detection changes are reflected in `HVNC-notes.md` (and `HvncEngine.ps1` if they apply to it)
- [ ] Checked with `tests\Run red-threat test.cmd` when a detection or colour changed
- [ ] No malware samples, secrets or personal data in the diff

## Screenshots

<!-- For UI changes. -->
