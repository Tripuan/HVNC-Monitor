# Security policy

## Supported versions

Only the [latest release](https://github.com/Tripuan/HVNC-Monitor/releases/latest) receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem in HVNC Monitor itself, for example:

- a way for malware to hide from the monitor, or to make it show green while an HVNC sign is present
- a crash or hang that malware could trigger on purpose
- anything that lets another program abuse the monitor's Administrator rights
- a problem in the build or release pipeline (for example a way to tamper with the published `AntiHVNC.exe`)

Report it privately instead:
**[Report a vulnerability](https://github.com/Tripuan/HVNC-Monitor/security/advisories/new)**
(Security tab → Report a vulnerability).

Please include the version, the Windows version, the steps to reproduce, and what you expected to happen.
You can expect a first reply within 7 days. Once a fix is released, you are credited in the advisory unless you
prefer not to be.

## Not a vulnerability

- **False positives** (a normal program shown in orange or red) and **missed detections** of a real HVNC
  sample: please open a normal issue with the matching template.
- Reports that need the attacker to already run code as Administrator or SYSTEM: the monitor runs at the
  same or a lower level and cannot defend against that (see "Limits" in the README).

## Verifying downloads

Every release lists the SHA256 of `AntiHVNC.exe` in `AntiHVNC.exe.sha256`. Check it with:

```powershell
Get-FileHash .\AntiHVNC.exe -Algorithm SHA256
```
