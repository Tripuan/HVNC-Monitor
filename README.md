# HVNC Monitor

[![CI](https://github.com/Tripuan/HVNC-Monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Tripuan/HVNC-Monitor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Tripuan/HVNC-Monitor)](https://github.com/Tripuan/HVNC-Monitor/releases/latest)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-blue)
![.NET Framework](https://img.shields.io/badge/.NET%20Framework-4.8-512BD4)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A live Windows monitor that looks for signs of **HVNC (Hidden Virtual Network Computing)**: the remote-control
technique in which malware creates an **invisible second desktop** on your PC, opens your browser there with
your own logged-in sessions, and lets an attacker use it while you see nothing on your screen.

The monitor is one small program (`AntiHVNC.exe`, about 115 KB). It needs nothing installed and runs on the
.NET Framework 4.8 built into every Windows 10 / 11 PC. Nothing is sent anywhere, and it never goes online
by itself.

> **Download:** [latest release](https://github.com/Tripuan/HVNC-Monitor/releases/latest): `AntiHVNC.exe` and its SHA256.
> [Code signing policy](CODE_SIGNING.md) · [Uninstall](#uninstall)

---

## What HVNC looks like

```mermaid
sequenceDiagram
    autonumber
    participant A as Attacker (C2 server)
    participant M as Malware on the PC
    participant H as Hidden desktop
    participant B as Browser (your profile)
    participant U as You (visible desktop)

    M->>H: CreateDesktop("hidden")
    M->>H: SetThreadDesktop, start explorer.exe
    M->>B: Start the browser on the hidden desktop<br/>(cloned or real profile, or remote debugging)
    A->>M: Mouse and keyboard over port 443 / 56001-56003
    M->>B: Replays the input
    B-->>A: Screen images of the hidden desktop
    Note over U: Your screen looks normal.<br/>The bank sees your PC, IP and cookies.
```

HVNC is a module inside larger malware families (TrickBot, WarzoneRAT, LOBSHOT, PureRAT / PureHVNC, VenomRAT
and others). MITRE ATT&CK calls it **T1564.003 Hidden Window**. Background and sources:
[HVNC-notes.md](HVNC-notes.md).

## What the monitor checks

```mermaid
flowchart LR
    I[(Threat data<br/>known C2 servers<br/>updated daily)] --> C5
    subgraph Windows["Read from Windows every 3 s"]
        D[Desktops in your session]
        P[Running programs<br/>path, parent, command line]
        S[Signatures<br/>WinVerifyTrust + catalogs]
        F[Program files<br/>CreateDesktop / SetThreadDesktop]
        N[TCP connections<br/>IPv4 + IPv6]
        L[DLLs loaded in browsers<br/>and Explorer]
    end

    D --> C1{Unknown desktop?}
    P --> C2{System name in the<br/>wrong folder?<br/>Odd parent?<br/>Remote debugging?<br/>Second browser on<br/>one profile?}
    S --> C3{Signed and<br/>trusted?}
    F --> C4{Unsigned program<br/>that creates desktops?}
    N --> C5{Known attacker server?<br/>Port 443, remote-access<br/>or RAT / PureHVNC port?}
    L --> C6{Unsigned DLL from<br/>a user folder?}

    C1 & C2 & C3 & C4 & C5 & C6 --> R[Colour per row<br/>+ overall banner<br/>+ log file]
```

| Colour | Meaning |
|---|---|
| 🟢 **Green** | Trusted: signed by a known publisher, or on your own trusted list |
| 🟠 **Orange** | Unknown: unsigned or unusual, but no HVNC sign on its own |
| 🔴 **Red** | Suspicious: a hidden desktop, a program masquerading as a Windows file, a browser with remote debugging, a RAT / PureHVNC port, an injected DLL… |
| ⚪ **Gray** | Could not be checked (run as Administrator for a full check) |

### Threat data: known attacker servers, malware files and bad drivers

Click **Update threat data** to download the daily list built from public feeds:

| Source | What | Effect in the monitor |
|---|---|---|
| [abuse.ch ThreatFox](https://threatfox.abuse.ch) + [Feodo Tracker](https://feodotracker.abuse.ch) (CC0) | Command-and-control servers (IP:port, domains) | A connection to one turns **red**, and so does the program that made it |
| [MalwareBazaar](https://bazaar.abuse.ch) (CC0) | SHA256 of recent samples of PureHVNC, PureRAT, AsyncRAT, XWorm, Remcos, VenomRAT, DCRat and other HVNC-capable families | A running program (or injected DLL) with that exact fingerprint turns **red** |
| [LOLDrivers](https://www.loldrivers.io) (Apache-2.0) | SHA256 of malicious and vulnerable Windows drivers | A loaded driver on the list gets a **red** (malicious) or **orange** (vulnerable) row |

The comparison runs on your PC. The only network request is downloading one public file, and nothing about
your PC is sent. To keep it current without clicking, turn on **Update the threat data automatically once a day**
in Settings (off by default, so the monitor never goes online by itself unless you choose this).

```mermaid
flowchart LR
    TF[ThreatFox<br/>C2 IP:port + domains] --> W
    FD[Feodo Tracker<br/>botnet C2 IPs] --> W
    MB[MalwareBazaar<br/>malware SHA256] --> W
    LD[LOLDrivers<br/>driver SHA256] --> W
    W["GitHub Actions, daily<br/>tools/Build-ThreatIntel.ps1"] --> R[("threat-intel release<br/>intel.json + .sha256")]
    R -- "Update threat data<br/>(SHA256 + format checked)" --> X[AntiHVNC.exe<br/>local comparison]
    L[intel.local.json<br/>your own list] --> X
```

Details, your own list (`intel.local.json`) and limits: [HVNC-notes.md](HVNC-notes.md#threat-data-known-attacker-servers-and-known-bad-files).

The six tiles at the top of the window (hidden desktops, suspicious, unknown, port 443, remote-access ports,
not verified) are **clickable filters**. Each row has buttons to open the file location, look the hash up on
VirusTotal, trust it, or end the process.

## How the program is built

```mermaid
flowchart TB
    subgraph exe["AntiHVNC.exe (C#, WPF, .NET Framework 4.8)"]
        Program["Program.cs<br/>options, self-elevation, --report mode"]
        Window["MainWindow.xaml(.cs)<br/>tiles, tabs, filters, buttons"]
        Engine["Engine.cs<br/>all checks, colours, events, log, trusted.json"]
        Native["Native.cs<br/>P/Invoke wrappers"]
        Intel["ThreatIntel.cs<br/>threat data: load, update,<br/>match servers / files / drivers"]
        Models["Models.cs<br/>Item, Snapshot, EventItem"]
    end

    Program --> Window
    Program -- "--report file.csv" --> Engine
    Window -- "background thread every N s" --> Engine
    Engine --> Native
    Engine --> Intel
    Engine --> Models
    Window --> Models

    Native --> API1["user32: EnumDesktops, OpenDesktop,<br/>EnumDesktopWindows"]
    Native --> API2["kernel32 / ntdll: Toolhelp32,<br/>QueryFullProcessImageName, command line"]
    Native --> API3["iphlpapi: GetExtendedTcpTable"]
    Native --> API4["wintrust: WinVerifyTrust,<br/>CryptCATAdmin (catalog signatures)"]
    Engine --> API5["WMI: DNS client cache"]
```

The original PowerShell version (`HvncEngine.ps1`, `HvncMonitorUI.ps1`, `HvncMonitor.ps1`) does the same checks
and is kept as a fallback.

## Using it

1. Download `AntiHVNC.exe` from the [latest release](https://github.com/Tripuan/HVNC-Monitor/releases/latest)
   and check the SHA256 if you like: `Get-FileHash AntiHVNC.exe`.
2. Double-click it. It asks for Administrator so it can check every program; it still works if you say no.
3. Green banner = nothing found. Click a red or orange row to see why it was flagged.
4. **Keep it running.** Closing the window leaves the monitor in the notification area (tray). Its icon shows the
   current colour, and a Windows notification pops up for every new red finding. In **Settings**, turn on
   **Start with Windows** to start it in the tray each time you sign in. This creates a Task Scheduler task named
   "HVNC Monitor"; turning the setting off removes the task. Use **Exit** in the tray menu to stop monitoring.
5. **Settings** also has the scan interval, the notification switches, automatic threat-data updates and your **trusted programs**. The list shows
   whether each trusted file is still unchanged (a changed file is no longer trusted), and lets you remove entries.

Command-line options:

| Option | What it does |
|---|---|
| `--no-elevate` | Don't ask for Administrator |
| `--interval N` | Seconds between scans (1–60). Overrides the interval in Settings (default 3) |
| `--report file.csv` | One scan without a window. Writes the CSV and `file.csv.summary.txt`. Exit code 0 = green, 1 = orange, 2 = red |
| `--update-intel` | Download the latest threat data and exit (or, with `--report`, update first, then scan) |
| `--background` | Start hidden in the tray (used by Start with Windows) |

The release is not code-signed yet, so Windows SmartScreen may warn the first time you run it.

## When it turns red

Click **What should I do?** in the red banner (or **What to do** on a red row). The guide adapts to the finding and
has buttons for each step. In short:

1. **Stop using this PC for anything sensitive:** no banking, email or shopping sign-ins on it for now. On a work
   or school PC, tell your IT or security contact right away.
2. **Disconnect it from the internet:** unplug the cable or turn off Wi-Fi. The monitor keeps watching.
3. **Keep the evidence:** export a report and keep the `logs` folder. Don't restart before this.
4. **Stop the program** (for a hidden desktop: the programs listed on it). This only stops it for now.
5. **Scan the PC:** a Full scan, then the Microsoft Defender Offline scan, in Windows Security (slightly older
   definitions while offline are still better than reconnecting).
6. **From another device,** change your email password first, then banking and other accounts, sign out of
   other sessions, turn on two-step verification, and call your bank about recent payments.
7. **If it comes back, or you are unsure,** get professional help. After a confirmed infection, the surest
   fix is reinstalling Windows: back up only documents and photos (not programs or scripts) and scan the backup.

A red finding is a strong sign, not proof, but treat it as real until you know otherwise.

## Testing the red alerts safely

`tests\Run red-threat test.cmd` imitates HVNC signs **without any malware** for 60 seconds, then cleans up:
a hidden desktop, a fake `svchost.exe` and `mstsc.exe` in `%TEMP%`, loopback listeners on the PureHVNC and
Quasar ports, and Edge with remote debugging on a throw-away profile. Open the monitor first, then run it.
Details are in [HVNC-notes.md](HVNC-notes.md#testing-the-red-alerts).

## Building from source

Needs the [.NET SDK](https://dotnet.microsoft.com/download) (any recent version) on Windows.

```powershell
git clone https://github.com/Tripuan/HVNC-Monitor.git
cd HVNC-Monitor
dotnet test AntiHVNC.sln -c Release      # build + all tests
.\build.cmd                               # puts AntiHVNC.exe in the repo root
```

## CI/CD

```mermaid
flowchart LR
    dev([Branch + commit]) --> pr[Pull request / push]
    pr --> ci

    subgraph ci["CI (ci.yml, windows-latest)"]
        direction TB
        b[Build, warnings = errors] --> t[xUnit tests]
        t --> s["Smoke scan: --report"]
        s --> a[AntiHVNC.exe as<br/>run download, 14 days]
        lint[PSScriptAnalyzer<br/>PowerShell files]
    end

    ci -- green --> main[(main)]
    main --> tag([git tag v1.2.3<br/>git push origin v1.2.3])
    tag --> rel

    subgraph rel["Release (release.yml)"]
        direction TB
        rb[Build with version 1.2.3] --> rt[Tests]
        rt --> sign["Sign exe<br/>(if certificate secret set)"]
        sign --> pub[GitHub Release:<br/>AntiHVNC.exe + .sha256]
    end
```

Dependabot proposes updates for GitHub Actions and NuGet packages every month.

## Repository layout

```
├── src/AntiHVNC/            C# source of AntiHVNC.exe
├── tests/AntiHVNC.Tests/    xUnit tests
├── tests/                   red-alert simulator (harmless)
├── .github/workflows/       ci.yml, release.yml, threat-intel.yml (daily threat data)
├── tools/                   Build-ThreatIntel.ps1
├── Hvnc*.ps1                PowerShell version (fallback)
├── HVNC-notes.md            research notes and how each check maps to them
└── build.cmd                local build
```

## Uninstall

There is no installer: the monitor is one file plus the files it keeps next to it. To remove it completely:

1. Start the monitor as Administrator (**Restart as Administrator**), open **Settings**, untick **Start with Windows**
   and **Also write alerts to the Windows Event Log**, and click **Save**. This removes the scheduled task and the
   Event Log source.
2. In **Settings > Blocked programs**, remove every block you no longer want (Windows Firewall rules named
   "HVNC Monitor - block ..."; this also needs Administrator).
3. Exit the monitor with the tray icon > **Exit** (closing the window only hides it in the tray), then delete its
   folder. That removes `AntiHVNC.exe` and everything it keeps next to it: `trusted.json`, `settings.json`,
   `intel.json` (and `intel.local.json` if you made one) and `logs\`.

Every system change the monitor can make is listed in the [code signing policy](CODE_SIGNING.md#changes-to-your-system).

## Limits

- It detects **signs** of HVNC on the PC it runs on. It is not an antivirus, and it does not remove anything
  by itself (End process and Block network are buttons you click; Block network adds a Windows Firewall rule
  that you can remove in Settings > Blocked programs).
- Attackers can change ports and rename files. The signature, desktop and parent-process checks matter more
  than the port list.
- A program running as Administrator or SYSTEM can hide from, or stop, a monitor that runs as a normal user.

## Contributing and security

- What's planned next: [ROADMAP.md](ROADMAP.md) (three phases, each item tracked as an issue).
- Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). `main` is protected; changes go through a
  pull request with green CI.
- Found a **false positive** or a missed detection? Open an issue with the matching template.
- Found a **security problem** in the monitor itself? Please report it privately: see [SECURITY.md](SECURITY.md).
- Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org)
(application in preparation: until it is accepted, releases are unsigned and list their SHA-256). Who may change and
approve releases, what the monitor sends over the network and what it changes on your PC:
[CODE_SIGNING.md](CODE_SIGNING.md).

## License

[MIT](LICENSE) © 2026 Tripuan. Provided as-is, without warranty: a detection aid, not a guarantee that a PC is
clean.
