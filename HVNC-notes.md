# HVNC: key points and how this tool uses them

Source: Brandefense Odin Research, "What is HVNC?" (https://brandefense.io/odin-research/what-is/hvnc/),
which also cites MITRE ATT&CK and Elastic Security Labs. The notes below are paraphrased. Items marked
**[IMPORTANT]** are the facts the detector is built on.

## 1. What HVNC is

- **[IMPORTANT]** HVNC (Hidden Virtual Network Computing) makes a **second, invisible Windows desktop** on
  the victim PC. It runs programs there, mostly the browser, and streams that desktop to the attacker.
  The victim sees nothing on their screen.
- MITRE ATT&CK: **T1564.003 Hidden Window** (under T1564 Hide Artifacts). It is a technique, not
  a single malware family.
- **[IMPORTANT]** It is usually a module inside a larger malware family. Named families: **TrickBot,
  WarzoneRAT, LOBSHOT, PureRAT (PureHVNC), VenomRAT** (an HVNC fork), **GlassWorm**, ShadowHVNC.

## 2. How it works

1. **[IMPORTANT]** The malware calls **`CreateDesktop`**, then **`SetThreadDesktop`** to move its thread onto
   the new desktop. Elastic documented exactly this pair in LOBSHOT.
2. **[IMPORTANT]** Per MITRE, the hidden desktop gets **its own `explorer.exe`**, and programs started there
   are invisible on the real desktop.
3. **[IMPORTANT]** The attacker starts a **browser** there, using either a **cloned copy of your browser
   profile** or, with a newer plugin, **your real profile**. Since Chrome, Edge and Brave version 127, a
   cloned profile can't decrypt cookies, so attackers moved to using the real profile.
4. Everything comes from **your PC, your IP address and your logged-in sessions**, so the bank's
   "new device / new location" checks don't trigger. Cookies are never moved.
5. A related cookie-theft method relaunches the browser with a **remote-debugging port** opened by a script.
6. HVNC DLLs also referenced **Windows UI Automation**, which lets them control windows without a visible user.

## 3. Network

- **[IMPORTANT]** **Port 443**: all 8 ShadowHVNC servers counted by Odin used port 443, so the traffic
  looks like normal HTTPS.
- **[IMPORTANT]** **Ports 56001-56003**: 44 of 61 PureRAT / PureHVNC servers used these sequential ports.
- Staging: a server held five HVNC DLL builds of about 59-83 KB, alongside XWorm, XenoRAT and Remcos kits.
- How it gets in: HVNC needs a foothold first. It arrives through loaders, malicious ads leading to
  fake download sites (LOBSHOT), and lure documents (fake tax forms).

## 4. Detection advice from the article

- **[IMPORTANT]** Connect `CreateDesktop` / `SetThreadDesktop` calls to unusual process trees.
- **[IMPORTANT]** Alert when an **unsigned** program creates a desktop and then starts a browser.
- **[IMPORTANT]** Flag **browser or `explorer.exe` started by unusual parents** (an unknown DLL host or a script).
- **[IMPORTANT]** Flag a **second copy of the user's browser on the same profile** while the user is active.
- Flag **`mstsc.exe` running outside System32**.
- Treat an unexpected hidden desktop or remote-control session as a high-priority incident.

## 5. Protection advice from the article

- Keep browsers updated: newer cookie protection forces attackers into noisier methods.
- Use phishing-resistant MFA, plus extra confirmation for payments.
- Download software only from official sites. LOBSHOT spread through Google Ads that led to fake download pages.
- Limit who can install software.

---

## How each point maps to the tool

| Article point | Check (`Engine.cs` and `HvncEngine.ps1` unless marked exe only) | Colour |
|---|---|---|
| CreateDesktop creates a hidden desktop | Lists all desktops in your session; anything but Default / Winlogon / Disconnect / Screen-saver | Red |
| SetThreadDesktop plus programs on it | Lists the programs that have windows on each hidden desktop | Red |
| Unsigned program that creates desktops | Scans each program file for CreateDesktop / SetThreadDesktop (imports and text) and checks its signature | Red if unsigned, note only if signed |
| Explorer on the hidden desktop | Extra `explorer.exe` instance (normal helper instances are ignored) | Orange (Red if on a hidden desktop) |
| Browser / Explorer started by an unusual parent | Parent is rundll32, regsvr32, mshta, wscript, cscript, powershell, msiexec, etc., or an unsigned program. The exe also knows parents that have **already exited** (process-start watcher). An exited parent is Red only when it looks like a loader: unsigned (or deleted before it could be checked) **and** it ran for under 5 s **and** from Temp, AppData, ProgramData, Public, Downloads or Desktop (not the rest of the user profile, where unsigned command-line tools often open a browser and quit); otherwise Orange, so setup programs that open the browser at the end are not Red. A parent seen as signed while its file existed is fine | Red (cmd.exe = Orange; exited non-loader parents = Orange) |
| Short-lived loader (exe only) | Process-start watcher (250 ms polling, plus Windows start events as Administrator) remembers starts for 30 min. An unsigned program, or one whose file is already gone, that started and exited between two scans is listed with its parent → child chain | Info line in the alerts timeline |
| Second browser on the same profile | Two main browser processes on one user-data folder, seen in 2 scans in a row | Red |
| Cloned browser profile | Browser profile folder inside Temp | Orange |
| Browser started with remote debugging | `--remote-debugging-port` / `--remote-debugging-pipe` on the main browser process (its helper processes inherit the switch and are not flagged again) | Red (WebView2 = Orange) |
| Hidden browser window | Main browser process started with `--headless` | Orange |
| mstsc.exe outside System32 | Also any Windows system file name running outside C:\Windows | Red |
| Unsigned program in a user folder | Program is not signed (and not a Store app or trusted by you) and runs from a user-writable folder: anywhere in the user profile (Documents, Downloads, Desktop, AppData, ...), Temp, ProgramData or Public | Orange |
| Tampered or stolen-certificate program | Signature is broken (file changed after signing) or the signing certificate is revoked or distrusted by Windows (for a signature that is not valid, the signer's certificate is checked against the local revocation cache and Windows' list of distrusted certificates; never online, so a revocation Windows has not cached yet is not seen) | Red |
| Explaining green | Valid signature, a Microsoft Store package, a file you marked as trusted (hash must still match), or AntiHVNC.exe itself (exe only - its own code mentions CreateDesktop) | Green |
| HVNC module injected straight into memory (exe only) | Every ~30 s in browsers and Explorer: executable memory that no file backs (private or mapped) and that starts with a PE header - reflective DLL injection / manual mapping. JavaScript and .NET JIT code is executable private memory too, but never has a PE header, so it is not flagged. **Red only with a second sign**: part of it is writable AND executable, or the process has another Red finding; otherwise Orange, because some security / EDR, anti-cheat, copy-protection (packers) and accessibility tools map images like this too (and keep them mapped, so staying is not a second sign). A process whose memory is too fragmented to walk completely gets an Orange note. A scan of 132 processes on a development PC (24 Chrome processes, Explorer) found none. Not covered: header-wiped images, and processes this user cannot open (other users', protected; run as Administrator) | Red / Orange |
| Hidden desktop streamed to the attacker (exe only, Administrator) | Windows' per-connection byte counters (TCP extended statistics, IPv4), sampled every 2 s: a program that is NOT validly signed uploads at least 150 KB/s on average for 20 s without a pause. Signed programs (video calls, cloud backup, browsers) are never flagged for this. Short bursts and slow background traffic do not count. **Opt-in**: off until the user ticks "Watch for screen streaming" in Settings (or passes `--watch-uploads`). Without Administrator Windows refuses the counters and this check is off. Loopback (127.x) is ignored; LAN counts. **Not covered**: IPv6 connections, HVNC injected into a signed browser or Explorer (that process is green, so it is not measured), and an idle hidden desktop that sends few frames. **System change**: turning the counters on is a small in-memory change per connection (gone when the connection closes); the monitor turns off on exit what it turned on, never counters another tool (e.g. Resource Monitor) had on | Orange; Red when the program has another Red finding (e.g. windows on a hidden desktop) |
| HVNC DLL injected into the browser | Unsigned DLLs from user folders loaded into browsers / Explorer (checked every ~30 s) | Red |
| C2 on port 443 | Every connection on 443 / 8443 with its program, signer and host | Colour of the program |
| C2 on any other port | Unknown or untrusted program with an outgoing connection to the Internet / LAN, or listening for incoming connections, on a port that is not in this table | Colour of the program |
| PureRAT / PureHVNC ports 56001-56003 | Any connection on these ports | Red |
| RAT families listed in the article | Default ports of Remcos 2404, Quasar 4782, njRAT 5552, AsyncRAT/VenomRAT 6606/7707/8808, XWorm 7000. Port 4444 (Metasploit / Meterpreter default, general knowledge) is a **weak** port: Orange at most, because Selenium Grid, I2P and test servers use it too | Red if the program is untrusted, otherwise Orange |
| Remote-control sessions | RDP 3389, VNC 5800/5900-5903, TeamViewer 5938, AnyDesk 6568/7070, RustDesk 21115-21119, Radmin 4899, WinRM 5985/5986, SSH 22 | Orange |
| Loader survives a restart (general knowledge, not from the article) | Startup scan, refreshed about every 30 scans: Run / RunOnce keys (this user and all users, also 32-bit), the Startup folders (shortcuts resolved), enabled scheduled tasks and automatic services. For rundll32 / regsvr32 / PowerShell / script hosts the script or DLL they are given is checked; Windows Installer ("advertised") shortcuts are resolved to their real program. Shown in the **Startup** tab. Green: validly signed (also in AppData: Discord, Teams and so on), a Microsoft Store package, a file you trusted (same hash), or this monitor's own Start with Windows task. Gray: the file is missing (left-over entry) or the command could not be resolved. Scheduled tasks that take longer than 20 s to list are left out of that round. The threat-data match is exe only | Orange: target not validly signed (an unsigned target in a user-writable folder gets that as a second reason), or a script host or cmd /c given code inline; Red: unsigned target that can create hidden desktops, a broken or revoked signature, or (exe only) the file is on the threat-data list |
| Known malware file (exe only) | SHA256 of each running program (and of unsigned DLLs found in browsers / Explorer) is on the MalwareBazaar list of HVNC-capable families | Red |
| Malicious / vulnerable driver (exe only) | SHA256 of each loaded kernel driver is on the LOLDrivers list (checked every 20 scans - about once a minute at the default 3 s interval - and right after an update); shown as a "Driver" row in the Programs tab | Red (malicious) / Orange (vulnerable, or unverified entry) |
| Known C2 servers (exe only) | Remote IP:port or DNS name is on the threat data list (abuse.ch ThreatFox + Feodo Tracker, updated daily). The program that made the connection turns red too | Red (confidence ≥ 75 %), Orange (lower confidence, or same IP on another port) |
| Cut the attacker off (exe only; an action, not a check) | **Block network** button: an outbound Windows Firewall rule for the selected program, after a confirmation, as Administrator. Rules are in the group "HVNC Monitor" and listed in Settings > Blocked programs, where they can be removed | - |
| Looking back after the fact (exe only; not a check) | Every alert is kept in `logs/alerts.jsonl` and shown again in the Alerts timeline after a restart. Optional copy to the Windows Event Log (Application, source "HVNC Monitor", events 1001 / 1002 / 1003), off by default | - |

The RAT default ports and remote-tool ports come from general knowledge, not from the article. Attackers can
change ports, so the program and signature checks matter more than the port.

---

## Files

| File | What it is |
|---|---|
| `AntiHVNC.exe` | **The program.** One file, double-click to run. Needs nothing installed (uses .NET Framework 4.8, built into Windows 10 / 11). Copy it anywhere; it keeps `logs\`, `trusted.json` and `settings.json` next to itself. If you move it after turning on Start with Windows, open Settings once from the new place and save to re-point the task. |
| `Start HVNC Monitor.cmd` | Starts `AntiHVNC.exe` (or the PowerShell version if the exe is missing). |
| `src\AntiHVNC\` | C# source of the exe (`Engine.cs` = the checks above, `Native.cs` = Windows API calls, `MainWindow.xaml` = the window). |
| `build.cmd` | Rebuilds `AntiHVNC.exe` from `src\` (needs the .NET SDK). |
| `HvncEngine.ps1`, `HvncMonitorUI.ps1`, `HvncMonitor.ps1` | The original PowerShell version (same checks, except the threat-data checks, which are exe only). Kept as a fallback and for the console mode. |
| `AntiHVNC.sln`, `tests\AntiHVNC.Tests\` | Solution and xUnit tests (port table, options, trusted.json, signatures, a full scan). |
| `.github\workflows\` | GitHub Actions: `ci.yml` (build + tests + smoke scan on every push / pull request) and `release.yml` (publishes a Release on a `v*` tag). |

## Development workflow (GitHub)

1. Make a branch: `git switch -c feature/my-change`, change the code, run `dotnet test AntiHVNC.sln -c Release`.
2. Push and open a pull request. **CI** builds with warnings as errors, runs the tests, runs one
   `--report` scan, lints the PowerShell files, and attaches the built `AntiHVNC.exe` to the run.
3. Merge into `main` when CI is green.
4. To publish a version: `git tag v1.1.0` then `git push origin v1.1.0`. **Release** builds the exe with
   that version number, runs the tests and creates a GitHub Release with `AntiHVNC.exe` and its SHA256.
5. Optional code signing: add repository secrets `SIGNING_CERT_PFX` (base64 of a .pfx) and
   `SIGNING_CERT_PASSWORD`; the release workflow then signs the exe. Without them, releases are unsigned.

Dependabot proposes updates for the GitHub Actions and NuGet packages once a month.

## Testing the red alerts

`tests\Run red-threat test.cmd` (or `tests\Simulate-RedThreats.ps1`) imitates HVNC signs without any
malware, for 60 seconds, then stops and deletes everything. Open the monitor first, then run it:

| Scenario | What it does | Expected in the monitor |
|---|---|---|
| `HiddenDesktop` | Unsigned test program creates desktop `HvncSimDesktop` with a window on it, and streams ~320 KB/s of zeros to itself over loopback | Desktop + program red, "Hidden desktops" tile = 1; as Administrator also "Steady upload of about … KB/s" (the test passes `--watch-uploads --count-loopback-uploads`) |
| `Masquerade` | Test program named `svchost.exe` runs from `%TEMP%` | Red: "Uses the name of a Windows system file … masquerading" |
| `Mstsc` | Test program named `mstsc.exe` runs from `%TEMP%` | Red: "mstsc.exe … running outside System32" |
| `RatPorts` | Listens on 127.0.0.1:56001 and :4782 (loopback only) | Two red Network rows (PureRAT / PureHVNC, Quasar) |
| `BrowserDebug` | Edge with remote debugging, a Temp profile, started by PowerShell (a window opens) | `msedge.exe` red |
| `InjectedCode` | A **test program named `msedge.exe`** in `%TEMP%\HvncSim\injected` (never the real browser) copies its own PE header into executable memory inside itself; nothing in it runs | That `msedge.exe` red: program code in memory that belongs to no file. Exe only |
| `StartupEntry` | A temporary Run value `HvncSimStartup` (this user) points to the unsigned test program; removed at the end | Startup tab: `HvncSimStartup` red - unsigned program that starts automatically and can create hidden desktops |
| `ShortLivedLauncher` | Unsigned `update-helper.exe` in `%TEMP%` starts Edge (Temp profile) and exits after 0.6 s | `msedge.exe` red: started by an UNSIGNED program (it has already exited). Exe only, needs the monitor running |

Examples: `"Run red-threat test.cmd" HiddenDesktop,RatPorts`, or
`powershell -ExecutionPolicy Bypass -File tests\Simulate-RedThreats.ps1 -Scenario Masquerade -Seconds 120`.
Not simulated: a second browser on your real profile, or a DLL injected into the REAL browser (`InjectedCode`
imitates it inside its own test process instead). Doing those
safely would mean tampering with your real browser.

**Automated version:** `tests\Test-Detections.ps1` starts the simulator, scans with `AntiHVNC.exe --report` and with
`HvncEngine.ps1`, and fails unless every expected row is red with the expected reason (12 checks for the exe - the
upload check only as Administrator, as in CI - and 9 for the PowerShell engine, about 50 s). The exe watches process starts from before the simulator runs
(`--watch-seconds`), so the short-lived launcher is covered too. CI runs it on every push and pull request (job "Detection test"). The expectations come from the simulator
itself (`-ExpectFile`), so a new scenario only needs `Add-Expect` lines in `Simulate-RedThreats.ps1`.

```powershell
dotnet build src\AntiHVNC\AntiHVNC.csproj -c Release
powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1            # both engines
powershell -ExecutionPolicy Bypass -File tests\Test-Detections.ps1 -Engine Exe -Scenario RatPorts
```

Command-line options of `AntiHVNC.exe`:

- `--no-elevate`: don't ask for Administrator.
- `--interval N`: seconds between scans (1–60). Overrides the interval chosen in Settings (default 3).
- `--report file.csv`: run one scan without the window, write the CSV plus `file.csv.summary.txt`. Exit code 0 = green, 1 = orange, 2 = red.
- `--screenshot file.png` (with `--screenshot-settings` or `--screenshot-guide`): self-test images of the window,
  the Settings dialog or the red-alert guide.
- `--separate-instance`: for testing only - run even when a monitor is already running in this session.
- `--background`: start hidden in the tray (the Start with Windows task uses this). Only one monitor runs per
  user session: starting the exe again brings the running one to the front.
- `--watch-seconds N` (with `--report`): record process starts for up to N seconds before the scan (ends early
  when `<report>.scan-now` appears), so short-lived launchers are caught. Used by the detection test.
- `--update-intel`: download the latest threat data and exit (0 = OK, 3 = failed; details in `logs\intel-update.log`).
  Combine with `--report` to update first, then scan. `--intel-url https://...` uses another copy of `intel.json`.

## Threat data (known attacker servers and known-bad files)

- **Sources:**
  - [abuse.ch ThreatFox](https://threatfox.abuse.ch) (CC0): command-and-control IP:port and domains of the last 7 days, confidence ≥ 50 %.
  - [Feodo Tracker](https://feodotracker.abuse.ch) (CC0): botnet C2 IPs.
  - [MalwareBazaar](https://bazaar.abuse.ch) (CC0): SHA256 of the latest (up to 1,000 each) exe / dll samples of PureHVNC,
    PureRAT, AsyncRAT, XWorm, RemcosRAT, VenomRAT, DCRat, NjRAT, QuasarRAT, AveMariaRAT (WarzoneRAT), LOBSHOT, TinyNuke,
    TrickBot, DarkGate, IcedID, plus anything tagged `hvnc` (about 6,000 fingerprints in total).
  - [LOLDrivers](https://www.loldrivers.io) (Apache-2.0): SHA256 of malicious and vulnerable Windows drivers
    (attackers load vulnerable signed drivers to switch off security tools - "bring your own vulnerable driver").
- **What is checked:** connections (servers / domains), every running program file and unsigned DLLs loaded into
  browsers / Explorer (fingerprints; files over 100 MB are skipped), and loaded kernel drivers (fingerprints, about
  once a minute and right after an update). Only drivers that are on the list get a row.
- **A vulnerable driver is not malware.** Old versions of hardware tools (RGB, fan control, overclocking, anti-cheat)
  often ship one. Orange means: update or remove the program that installed it, or turn on Windows' own
  "Microsoft Vulnerable Driver Blocklist" (Windows Security → Device security → Core isolation).
- **Build:** the GitHub workflow `threat-intel.yml` runs `tools\Build-ThreatIntel.ps1` every day at 04:23 UTC and
  publishes `intel.json` + `intel.json.sha256` on the `threat-intel` pre-release. ThreatFox and MalwareBazaar need
  the repository secret `ABUSECH_AUTH_KEY` (free key from https://auth.abuse.ch/); without it they are skipped.
  The builder runs under Windows PowerShell 5.1 (the LOLDrivers JSON needs .NET Framework's JSON reader).
  Run it by hand with "publish" switched off to only build and download the file from the run.
- **Use:** the **Update threat data** button (or `--update-intel`) downloads the file next to `AntiHVNC.exe`,
  checks its SHA256 and format, and only then replaces the old one. Nothing about the PC is sent: all
  comparisons are local. Without the file, the monitor works exactly as before.
- **Automatic update (opt-in):** with "Update the threat data automatically once a day" ticked in Settings, the
  running monitor checks a minute after start and then every 10 minutes, and downloads when its copy is missing or
  more than 24 hours old, at most once every 6 hours (also after a failure). Results go to `logs\intel-update.log`;
  nothing pops up. Off by default.
- **Your own list:** put `intel.local.json` (same format) next to the exe; it is merged and never overwritten.
  Example: `{"format":1,"servers":[{"ip":"203.0.113.5","port":4444,"family":"Pentest box","confidence":100}],"domains":[]}`
- **Limits:** the list only knows servers someone has already reported, and many C2 servers live for hours.
  A connection that is *not* on the list is not proof of anything. The status bar says when the data is more
  than 7 days old. GitHub pauses scheduled workflows after 60 days without commits; run it by hand from the
  Actions tab if that happens.

Differences from the PowerShell version:

- Signatures are checked with the Windows `WinVerifyTrust` API, including catalog-signed Windows files, and never go online.
- Program paths and command lines are read directly with `PROCESS_QUERY_LIMITED_INFORMATION` instead of WMI.
- It has the threat-data checks (known C2 servers, malware files, bad drivers).
- It recognises its own exe, because its code naturally mentions CreateDesktop / SetThreadDesktop.
