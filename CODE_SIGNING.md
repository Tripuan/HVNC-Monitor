# Code signing policy

HVNC Monitor (`AntiHVNC.exe`) is an open-source (MIT) Windows program. This page says who may change it, how a
release is built and signed, what it sends over the network and what it changes on your PC.

## Signing

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

> **Status:** the project is preparing its application to SignPath Foundation
> ([issue #18](https://github.com/Tripuan/HVNC-Monitor/issues/18)). Until it is accepted, releases are not signed;
> each release lists the SHA-256 of `AntiHVNC.exe` so you can check the file you downloaded.

Once signing is active:

- Only `AntiHVNC.exe` from this repository is signed. Test scripts such as `tests/Simulate-RedThreats.ps1` (a harmless
  simulator of HVNC signs, used to test the monitor) are never signed.
- Every release is built from the tagged source on **GitHub-hosted runners** by the
  [Release workflow](.github/workflows/release.yml), never on a personal computer. The workflow submits the exe to
  SignPath, and the signed file is published together with its SHA-256.
- Every signing request is **approved by hand** by an approver (below) before the file is signed.
- Windows shows **SignPath Foundation** as the publisher.

## Team roles

| Role | Who | What they may do |
|---|---|---|
| Committers and reviewers | [Tripuan](https://github.com/Tripuan) | Change the source. Changes reach `main` through pull requests with passing checks (a repository ruleset; only the owner can bypass it, for emergencies). Pull requests from anyone else are reviewed by a committer before they are merged. |
| Approvers | [Tripuan](https://github.com/Tripuan) (repository owner) | Approve each signing request on SignPath. |

All team members use multi-factor authentication for GitHub and for SignPath.

## Privacy policy

This program will not transfer any information to other networked systems unless specifically requested by the user
or the person installing or operating it.

In detail, the monitor goes online only for these actions, each started by you:

- **Update threat data** (a button), or the daily automatic update once you turn it on in Settings (off by default):
  downloads one public file (`intel.json` and its SHA-256) from this project's GitHub releases, or from the https address
  you give with the command-line option `--intel-url`. Nothing about your PC is sent; GitHub sees the request like any download
  ([GitHub's privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)).
- **Check on VirusTotal** (a button): opens virustotal.com in your browser with the file's SHA-256. Only the hash is
  sent, never the file; VirusTotal's own privacy policy applies to that page.

Scans, the alert history and all settings stay on your PC, in the folder of `AntiHVNC.exe`.

## Changes to your system

The monitor only reads by default. These changes happen only when you choose them, and each can be undone:

| Change | When | How to undo it |
|---|---|---|
| End a process | **End process** button, after a confirmation | Start the program again |
| Scheduled task "HVNC Monitor" (starts the monitor when you sign in) | **Start with Windows** in Settings (Administrator) | Untick it in Settings |
| Windows Firewall rule "HVNC Monitor - block ..." (one program's outgoing connections) | **Block network** button, after a confirmation (Administrator) | **Unblock network**, or Settings > Blocked programs > Remove block (Administrator) |
| Event Log source "HVNC Monitor" (Application log) | **Also write alerts to the Windows Event Log** in Settings (Administrator) | Untick it in Settings |
| Windows' per-connection TCP byte counters (in memory only) | **Watch for screen streaming** in Settings (Administrator) | Untick it, or exit the monitor: it turns off what it turned on |
| `trusted.json`, `settings.json`, `intel.json`, `logs\` (text log, `alerts.jsonl`, `intel-update.log`) next to `AntiHVNC.exe` | Trust this program, Settings, Update threat data, every alert | Delete them (see [Uninstall](README.md#uninstall)) |

Reports and screenshots you export go only where you choose to save them.

There is no installer. To remove the monitor, follow [Uninstall](README.md#uninstall) in the README.
