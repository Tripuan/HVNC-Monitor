# Roadmap

Two phases. **Phase 1** makes HVNC Monitor real protection: it runs all the time, tells you when something
happens, and every detection is tested automatically. **Phase 2** adds the detections that catch what the current
3-second snapshots miss.

Every item follows the same pipeline and the rules in [CLAUDE.md](CLAUDE.md) / [CONTRIBUTING.md](CONTRIBUTING.md):
.NET Framework 4.8 with no NuGet in the app, read-only and offline by default, careful Red / Orange.

```mermaid
flowchart LR
    I[Issue + branch] --> B[Build it<br/>/new-detection for checks]
    B --> T[Tests<br/>unit + simulator scenario]
    T --> R[detection-safety-reviewer]
    R --> P[PR: CI green]
    P --> M[Squash-merge to main]
    M --> X{Phase<br/>milestone done?}
    X -- no --> I
    X -- yes --> Q[engine-parity-reviewer] --> V[Tag vX.Y.0<br/>Release]
```

---

## Phase 1: always on, always tested (v1.3.0)

| # | Item | What "done" means | Size |
|---|---|---|---|
| [1.1](https://github.com/Tripuan/HVNC-Monitor/issues/13) | **Detection test in CI** | A `detection` job on `windows-latest` runs `tests/Simulate-RedThreats.ps1` (all scenarios), then `AntiHVNC.exe --report`, and fails unless the report is red with the expected reason for each scenario. The simulator gets a `-Report` mode that prints the expectations as JSON. | S |
| [1.2](https://github.com/Tripuan/HVNC-Monitor/issues/14) | **Background mode** | Tray icon with a status colour; closing the window hides it; "Start with Windows" option (elevated scheduled task at logon, created and removed only from the settings, never silently); Windows notification for every new Red alert and a quiet one for Orange. | M |
| [1.3](https://github.com/Tripuan/HVNC-Monitor/issues/15) | **Settings page** | Scan interval, start with Windows, notifications on/off, automatic threat-data update on/off, trusted programs list (view / remove). Stored in `settings.json` next to the exe. | M |
| [1.4](https://github.com/Tripuan/HVNC-Monitor/issues/16) | **Automatic threat-data update (opt-in)** | Off by default. When on: once a day in the background, using the existing download and SHA256 check; the status bar and tray show the age; failures are quiet and retried next day. | S |
| [1.5](https://github.com/Tripuan/HVNC-Monitor/issues/17) | **"I have a red alert" guide** | A button on red rows that opens plain steps: disconnect from the internet, end the process, change passwords and call the bank from *another* device, keep the log, export the report. | S |
| [1.6](https://github.com/Tripuan/HVNC-Monitor/issues/18) | **Code-sign the release** | A certificate in the `SIGNING_CERT_PFX` / `SIGNING_CERT_PASSWORD` secrets; `release.yml` already signs when they are set. Needs a certificate purchase, so it is the only item that depends on the owner. | S (+ cost) |

**Order:** 1.1 first (it guards everything after it), then 1.2 → 1.3 → 1.4, with 1.5 and 1.6 at any point.
**Release:** v1.3.0 when 1.1–1.5 are merged.

---

## Phase 2: catch what snapshots miss (v1.4.0)

| # | Item | What "done" means | Size |
|---|---|---|---|
| [2.1](https://github.com/Tripuan/HVNC-Monitor/issues/19) | **Process-start monitoring** | Process-start events (WMI `Win32_ProcessStartTrace` as Administrator, a fast-poll fallback otherwise), so a short-lived loader or a desktop that exists for a second is still seen. A "recent starts" list keeps parent → child chains for the alerts timeline. Existing parent-process rules run on these events too. | M |
| [2.2](https://github.com/Tripuan/HVNC-Monitor/issues/20) | **In-memory injection scan** | For browsers and Explorer (every ~30 s; Administrator reaches more processes): executable memory not backed by a file that starts with a PE header, which is the sign of a reflectively injected HVNC module that the current DLL-file check cannot see. Red with a second sign (writable+executable, or another Red finding on the process), otherwise Orange. A simulator scenario imitates it inside its own test process, never in a real browser. | M–L |
| [2.3](https://github.com/Tripuan/HVNC-Monitor/issues/21) | **Screen-streaming detection** | Per-process upload rate (TCP extended statistics, Administrator, IPv4; opt-in in Settings because it turns on Windows' byte counters). Orange for a steady upload (≥ 150 KB/s for 20 s without a pause) from a program that is not validly signed; Red when that program has another Red finding, e.g. windows on a hidden desktop. Signed programs are never flagged for this. Thresholds documented and covered by a simulator scenario. | M |
| [2.4](https://github.com/Tripuan/HVNC-Monitor/issues/22) | **Persistence scan** | Run / RunOnce keys, Startup folders, scheduled tasks and services whose target is not validly signed (a signed program in AppData stays green, to avoid false alarms). Orange, Red when the target is also on the threat-data list or can create desktops. New "Startup" tab. | M |
| [2.5](https://github.com/Tripuan/HVNC-Monitor/issues/23) | **Block a program's network** | A user-initiated button: a Windows Firewall outbound block rule for that program's path, clearly named and listed in the settings so it can be removed. The only change the app makes to the system, so it needs a confirmation dialog. | S |
| [2.6](https://github.com/Tripuan/HVNC-Monitor/issues/24) | **History** | The alerts timeline survives restarts (`logs/` already has the text log; add a structured one); optional writing to the Windows Event Log so companies can collect alerts. | S |

**Order:** 2.1 → 2.2 → 2.3 (strongest new signals first), then 2.4, 2.5, 2.6.
**Release:** v1.4.0 when 2.1–2.4 are merged; 2.5 and 2.6 may follow in v1.4.x.

---

Progress: [Phase 1 milestone](https://github.com/Tripuan/HVNC-Monitor/milestone/1) · [Phase 2 milestone](https://github.com/Tripuan/HVNC-Monitor/milestone/2) · [all roadmap issues](https://github.com/Tripuan/HVNC-Monitor/issues?q=label%3Aroadmap)

## Rules for every item

- Detections update `Engine.cs`, a test, the `HVNC-notes.md` table and `HvncEngine.ps1`. Checks that need
  Administrator, events or the threat data may be exe-only; mark them "(exe only)" in the table.
- Each new detection gets a harmless simulator scenario, so item 1.1 tests it from then on.
- Run `detection-safety-reviewer` before every PR and `engine-parity-reviewer` before every release.
- Anything that changes the system (scheduled task, firewall rule) happens only after the user clicks, and can be undone from the settings.

## Later / not planned now

- YARA rules for HVNC code in unsigned programs (needs a native library next to the exe).
- Host names from ETW DNS events (the DNS cache is often empty).
- UI translations (Russian first).
- macOS version (would need a shared core library first; see the discussion of 2026-12-01).
- Out of scope: kernel-level self-protection and file-access monitoring (would need a driver).
