#requires -Version 5.1
<#
    HvncEngine.ps1 - detection engine shared by HvncMonitorUI.ps1 (window) and HvncMonitor.ps1 (console).
    Dot-source this file, then call Invoke-HvncScan. It only reads system state; it never changes anything
    and never sends anything over the network.

    Colour levels used everywhere:
      Green  = trusted (valid digital signature, nothing odd)
      Orange = unknown / untrusted (unsigned, remote-access port in use, unusual but not proof of malware)
      Red    = suspicious (matches an HVNC / RAT behaviour)
      Gray   = could not be verified (usually: run as Administrator)

    Checks (see HVNC-notes.md for where each one comes from):
      * hidden desktops (CreateDesktop) and the processes with windows on them (SetThreadDesktop)
      * executables that can create desktops, unsigned ones are red
      * browser / explorer started by script or DLL hosts, or by unsigned programs
      * a second browser instance on the same profile, browser profile cloned into Temp
      * browsers with remote debugging enabled (cookie/session theft)
      * extra explorer.exe instances
      * Windows system file names running from the wrong folder (incl. mstsc.exe outside System32)
      * unsigned DLLs from user folders loaded into browsers / explorer (injection)
      * connections on 443 and on remote-access / known RAT / PureHVNC ports
#>

if (-not ('Hvnc.Native' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace Hvnc
{
    public static class Native
    {
        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
        public delegate bool EnumDesktopProc(string lpszDesktop, IntPtr lParam);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        static extern IntPtr GetProcessWindowStation();
        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "EnumDesktopsW")]
        static extern bool EnumDesktops(IntPtr hwinsta, EnumDesktopProc lpEnumFunc, IntPtr lParam);
        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "OpenDesktopW")]
        static extern IntPtr OpenDesktop(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);
        [DllImport("user32.dll", SetLastError = true)]
        static extern bool CloseDesktop(IntPtr hDesktop);
        [DllImport("user32.dll", SetLastError = true)]
        static extern bool EnumDesktopWindows(IntPtr hDesktop, EnumWindowsProc lpfn, IntPtr lParam);
        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        public static List<string> GetDesktops()
        {
            var list = new List<string>();
            EnumDesktopProc cb = delegate(string name, IntPtr l) { list.Add(name); return true; };
            EnumDesktops(GetProcessWindowStation(), cb, IntPtr.Zero);
            GC.KeepAlive(cb);
            return list;
        }

        // PID -> number of top-level windows on the desktop. null = desktop could not be opened.
        public static Dictionary<int, int> GetDesktopWindowOwners(string desktop)
        {
            IntPtr h = OpenDesktop(desktop, 0, false, 0x0001 | 0x0040);
            if (h == IntPtr.Zero) return null;
            var owners = new Dictionary<int, int>();
            try
            {
                EnumWindowsProc cb = delegate(IntPtr hwnd, IntPtr l)
                {
                    uint pid;
                    GetWindowThreadProcessId(hwnd, out pid);
                    int c;
                    owners.TryGetValue((int)pid, out c);
                    owners[(int)pid] = c + 1;
                    return true;
                };
                EnumDesktopWindows(h, cb, IntPtr.Zero);
                GC.KeepAlive(cb);
            }
            finally { CloseDesktop(h); }
            return owners;
        }

        static readonly string[] WatchedImports = {
            "CreateDesktopA", "CreateDesktopW", "CreateDesktopExA", "CreateDesktopExW", "SetThreadDesktop"
        };
        static readonly string[] WatchedStrings = { "CreateDesktop", "SetThreadDesktop" };

        public class PeResult
        {
            public string[] Imports = new string[0];
            public string[] Strings = new string[0];
            public string Error;
        }

        public static PeResult ScanFile(string path)
        {
            var r = new PeResult();
            var imps = new List<string>();
            var strs = new List<string>();
            try
            {
                var fi = new FileInfo(path);
                if (fi.Length > 300L * 1024 * 1024) { r.Error = "file too large to scan"; return r; }
                byte[] b;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    b = new byte[fs.Length];
                    int off = 0;
                    while (off < b.Length) { int n = fs.Read(b, off, b.Length - off); if (n <= 0) break; off += n; }
                }
                foreach (var s in WatchedStrings)
                {
                    if (IndexOf(b, Encoding.ASCII.GetBytes(s)) >= 0 || IndexOf(b, Encoding.Unicode.GetBytes(s)) >= 0)
                        strs.Add(s);
                }
                if (strs.Count > 0)
                {
                    try { ParseImports(b, imps); } catch (Exception e) { r.Error = "PE parse: " + e.Message; }
                }
            }
            catch (Exception e) { r.Error = e.Message; }
            r.Imports = imps.ToArray();
            r.Strings = strs.ToArray();
            return r;
        }

        static int IndexOf(byte[] h, byte[] n)
        {
            int last = h.Length - n.Length;
            byte f = n[0];
            for (int i = 0; i <= last; i++)
            {
                if (h[i] != f) continue;
                int j = 1;
                while (j < n.Length && h[i + j] == n[j]) j++;
                if (j == n.Length) return i;
            }
            return -1;
        }

        static string ReadAscii(byte[] b, int off)
        {
            if (off < 0 || off >= b.Length) return null;
            int e = off;
            while (e < b.Length && b[e] != 0 && e - off < 512) e++;
            return Encoding.ASCII.GetString(b, off, e - off);
        }

        static int RvaToOff(byte[] b, int secOff, int nSec, uint rva)
        {
            for (int i = 0; i < nSec; i++)
            {
                int s = secOff + i * 40;
                if (s + 40 > b.Length) break;
                uint vsize = BitConverter.ToUInt32(b, s + 8);
                uint va = BitConverter.ToUInt32(b, s + 12);
                uint rawSize = BitConverter.ToUInt32(b, s + 16);
                uint raw = BitConverter.ToUInt32(b, s + 20);
                uint size = Math.Max(vsize, rawSize);
                if (rva >= va && rva < va + size)
                {
                    long off = (long)rva - va + raw;
                    return off < b.Length ? (int)off : -1;
                }
            }
            return -1;
        }

        static void ParseImports(byte[] b, List<string> found)
        {
            if (b.Length < 0x40 || b[0] != (byte)'M' || b[1] != (byte)'Z') return;
            int pe = BitConverter.ToInt32(b, 0x3C);
            if (pe <= 0 || pe + 24 > b.Length || BitConverter.ToUInt32(b, pe) != 0x4550) return;
            int nSec = BitConverter.ToUInt16(b, pe + 6);
            int optSize = BitConverter.ToUInt16(b, pe + 20);
            int opt = pe + 24;
            bool is64 = BitConverter.ToUInt16(b, opt) == 0x20b;
            int numDirs = BitConverter.ToInt32(b, opt + (is64 ? 108 : 92));
            int dd = opt + (is64 ? 112 : 96);
            int secOff = opt + optSize;
            if (numDirs > 1) ParseDir(b, secOff, nSec, BitConverter.ToUInt32(b, dd + 8), is64, false, found);
            if (numDirs > 13) ParseDir(b, secOff, nSec, BitConverter.ToUInt32(b, dd + 13 * 8), is64, true, found);
        }

        static void ParseDir(byte[] b, int secOff, int nSec, uint dirRva, bool is64, bool delay, List<string> found)
        {
            if (dirRva == 0) return;
            int d = RvaToOff(b, secOff, nSec, dirRva);
            if (d < 0) return;
            int step = delay ? 32 : 20;
            for (int guard = 0; guard < 4096 && d + step <= b.Length; guard++, d += step)
            {
                uint nameRva = BitConverter.ToUInt32(b, d + (delay ? 4 : 12));
                if (nameRva == 0) break;
                uint thunkRva;
                if (delay) thunkRva = BitConverter.ToUInt32(b, d + 16);
                else
                {
                    thunkRva = BitConverter.ToUInt32(b, d);
                    if (thunkRva == 0) thunkRva = BitConverter.ToUInt32(b, d + 16);
                }
                int t = RvaToOff(b, secOff, nSec, thunkRva);
                if (t < 0) continue;
                int tsz = is64 ? 8 : 4;
                for (int g2 = 0; g2 < 100000 && t + tsz <= b.Length; g2++, t += tsz)
                {
                    ulong v = is64 ? BitConverter.ToUInt64(b, t) : BitConverter.ToUInt32(b, t);
                    if (v == 0) break;
                    bool ordinal = is64 ? (v & 0x8000000000000000UL) != 0 : (v & 0x80000000UL) != 0;
                    if (ordinal) continue;
                    int n = RvaToOff(b, secOff, nSec, (uint)(v & 0x7FFFFFFF));
                    if (n < 0) continue;
                    string fn = ReadAscii(b, n + 2);
                    if (fn != null && Array.IndexOf(WatchedImports, fn) >= 0 && !found.Contains(fn)) found.Add(fn);
                }
            }
        }
    }

    public class Item
    {
        public string Key { get; set; }
        public string Category { get; set; }
        public string Level { get; set; }
        public int Pid { get; set; }
        public string Process { get; set; }
        public string Path { get; set; }
        public string Signer { get; set; }
        public string Parent { get; set; }
        public string CommandLine { get; set; }
        public string Direction { get; set; }
        public string Local { get; set; }
        public string Remote { get; set; }
        public string RemoteHost { get; set; }
        public int Port { get; set; }
        public string Service { get; set; }
        public string Kind { get; set; }
        public string State { get; set; }
        public string Desktop { get; set; }
        public string Location { get; set; }
        public string Summary { get; set; }
        public string Reasons { get; set; }
        public int Count { get; set; }
        public string CountText { get { return Count > 1 ? "x" + Count : ""; } }

        public int LevelRank { get { return Rank(Level); } }
        public string LevelText { get { return Text(Level); } }
        public string PidText { get { return Pid > 0 ? Pid.ToString() : ""; } }
        public string ServiceText
        {
            get
            {
                if (Port <= 0) return Service ?? "";
                return string.IsNullOrEmpty(Service) ? Port.ToString() : Port + "  " + Service;
            }
        }
        public string Stamp
        {
            get { return Level + "|" + Summary + "|" + Reasons + "|" + RemoteHost + "|" + Signer + "|" + Desktop + "|" + Process + "|" + Path + "|" + Count; }
        }

        public string Details
        {
            get
            {
                var sb = new StringBuilder();
                Add(sb, "Status", LevelText);
                Add(sb, "Type", Category);
                Add(sb, Category == "Startup" ? "Entry" : "Process", Process);
                Add(sb, "Starts from", Location);
                if (Pid > 0) Add(sb, "PID", Pid.ToString());
                Add(sb, "Path", Path);
                Add(sb, "Signed by", Signer);
                Add(sb, "Parent", Parent);
                Add(sb, "Direction", Direction);
                Add(sb, "Service", ServiceText);
                Add(sb, "Local", Local);
                Add(sb, "Remote", Remote);
                if (Count > 1) Add(sb, "Connections", Count + " identical connections (shown as one row)");
                Add(sb, "Remote host", RemoteHost);
                Add(sb, "State", State);
                Add(sb, "Desktop", Desktop);
                if (!string.IsNullOrEmpty(Reasons)) { sb.AppendLine(); sb.AppendLine("Why this colour:"); sb.AppendLine(Reasons); }
                if (!string.IsNullOrEmpty(CommandLine)) { sb.AppendLine(); sb.AppendLine("Command line:"); sb.AppendLine(CommandLine); }
                return sb.ToString();
            }
        }

        static void Add(StringBuilder sb, string k, string v)
        {
            if (!string.IsNullOrEmpty(v)) sb.AppendLine((k + ":").PadRight(13) + v);
        }

        public static int Rank(string level)
        {
            switch (level) { case "Red": return 0; case "Orange": return 1; case "Gray": return 2; default: return 3; }
        }
        public static string Text(string level)
        {
            switch (level) { case "Red": return "SUSPICIOUS"; case "Orange": return "UNKNOWN"; case "Gray": return "UNVERIFIED"; default: return "TRUSTED"; }
        }
    }

    public class EventItem
    {
        public DateTime Time { get; set; }
        public string Level { get; set; }
        public string Message { get; set; }
        public string TimeText { get { return Time.ToString("HH:mm:ss"); } }
        public string LevelText
        {
            get { switch (Level) { case "Red": return "SUSPICIOUS"; case "Orange": return "UNKNOWN"; case "Green": return "OK"; default: return "INFO"; } }
        }
    }

    public class Snapshot
    {
        public DateTime Time;
        public double ScanMs;
        public bool IsAdmin;
        public bool First;
        public List<Item> Connections = new List<Item>();
        public List<Item> Processes = new List<Item>();
        public List<Item> Desktops = new List<Item>();
        public List<Item> Startup = new List<Item>();
        public List<EventItem> Events = new List<EventItem>();
        public int ProcRed, ProcOrange, ProcGreen, ProcGray;
        public int StartupRed, StartupOrange;
        public int ConnRed, ConnOrange, ConnGreen, ConnGray;
        public int HiddenDesktops, RemoteAccess, Web443, Web443Trusted, Web443Red, Web443Orange;
        public string Health, Headline, Subline;
    }

    public static class Ui
    {
        // Update an ObservableCollection in place so the grid keeps its scroll position and selection.
        public static void Sync(ObservableCollection<Item> target, IList<Item> source)
        {
            var keys = new HashSet<string>();
            foreach (var s in source) keys.Add(s.Key);
            for (int i = target.Count - 1; i >= 0; i--)
                if (!keys.Contains(target[i].Key)) target.RemoveAt(i);
            var idx = new Dictionary<string, int>();
            for (int i = 0; i < target.Count; i++) idx[target[i].Key] = i;
            foreach (var s in source)
            {
                int j;
                if (idx.TryGetValue(s.Key, out j)) { if (target[j].Stamp != s.Stamp) target[j] = s; }
                else { target.Add(s); idx[s.Key] = target.Count - 1; }
            }
        }

        public static void Prepend(ObservableCollection<EventItem> target, IList<EventItem> source, int max)
        {
            for (int i = 0; i < source.Count; i++) target.Insert(0, source[i]);
            while (target.Count > max) target.RemoveAt(target.Count - 1);
        }

        public static Item Find(ObservableCollection<Item> c, string key)
        {
            foreach (var i in c) if (i.Key == key) return i;
            return null;
        }
    }
}
'@
}

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
$script:HvncSev = @{ Green = 0; Gray = 1; Orange = 2; Red = 3 }
$script:HvncTag = @{ Green = 'OK'; Gray = 'UNVERIFIED'; Orange = 'UNKNOWN'; Red = 'SUSPICIOUS' }

# Ports to watch. Kind: Web = HTTPS (where HVNC/C2 traffic hides), Remote = legitimate remote-desktop tools,
# Rat = default ports of common RATs that ship HVNC modules, Weak = an attack-tool default that legitimate software
# also uses (Orange at most), Malware = ports seen only for HVNC C2.
$script:HvncPorts = @{}
function Add-HvncPort($Ports, [string]$Name, [string]$Kind) {
    foreach ($p in @($Ports)) { $script:HvncPorts[[int]$p] = [pscustomobject]@{ Name = $Name; Kind = $Kind } }
}
Add-HvncPort 443                        'HTTPS'                          'Web'
Add-HvncPort 8443                       'HTTPS alt'                      'Web'
Add-HvncPort 3389                       'RDP Remote Desktop'             'Remote'
Add-HvncPort @(5800, 5900, 5901, 5902, 5903) 'VNC'                       'Remote'
Add-HvncPort 5938                       'TeamViewer'                     'Remote'
Add-HvncPort @(6568, 7070)              'AnyDesk'                        'Remote'
Add-HvncPort @(21115..21119)            'RustDesk'                       'Remote'
Add-HvncPort 4899                       'Radmin'                         'Remote'
Add-HvncPort @(5985, 5986)              'WinRM (PowerShell remoting)'    'Remote'
Add-HvncPort 22                         'SSH'                            'Remote'
Add-HvncPort @(56001, 56002, 56003)     'PureRAT / PureHVNC C2'          'Malware'
Add-HvncPort 2404                       'Remcos RAT default'             'Rat'
Add-HvncPort 4782                       'Quasar RAT default'             'Rat'
# Weak = a RAT / attack-tool default that legitimate software also uses (4444: Selenium Grid, I2P, test servers): Orange at most
Add-HvncPort 4444                       'Metasploit / Meterpreter default' 'Weak'
Add-HvncPort 5552                       'njRAT default'                  'Rat'
Add-HvncPort @(6606, 7707, 8808)        'AsyncRAT / VenomRAT default'    'Rat'
Add-HvncPort 7000                       'XWorm default'                  'Rat'

$script:HvncKnownDesktops    = @('Default', 'Winlogon', 'Disconnect', 'Screen-saver')
$script:HvncBenignDesktops   = @('^sbox_alternate_desktop')   # Chromium sandbox
$script:HvncBrowsers         = @('chrome', 'msedge', 'brave', 'firefox', 'opera', 'vivaldi', 'iexplore')
$script:HvncLolbins          = @('rundll32', 'regsvr32', 'mshta', 'wscript', 'cscript', 'powershell', 'pwsh',
                                 'msiexec', 'installutil', 'regasm', 'regsvcs', 'msbuild', 'cmstp', 'odbcconf')
$script:HvncSystemNames      = @('svchost', 'lsass', 'services', 'wininit', 'winlogon', 'csrss', 'smss', 'spoolsv',
                                 'taskhostw', 'sihost', 'ctfmon', 'dllhost', 'rundll32', 'conhost', 'runtimebroker',
                                 'mstsc', 'explorer', 'regsvr32', 'mshta', 'wscript', 'cscript', 'dwm', 'fontdrvhost',
                                 'lsaiso', 'wuauclt', 'userinit', 'taskmgr', 'searchindexer')
# the whole user profile (AppData, Documents, Downloads, Desktop, ...), Temp, ProgramData and Public
$script:HvncWritableRoots    = @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:TEMP, $env:ProgramData, $env:PUBLIC)
$script:HvncTempRoots        = @($env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), (Join-Path $env:windir 'Temp'))
$script:HvncTrustedRoots     = @($env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)})

$script:HE = @{
    LogDir       = $null
    FileScan     = @{}
    Sig          = @{}
    Static       = @{}
    Modules      = @{}
    DupSeen      = @{}
    Dns          = @{}
    PrevLevels   = @{}
    PrevHidden   = @{}
    StartupItems = $null
    StartupTrust = 'none'
    Trust        = @{}
    TrustStamp   = 'none'
    Hash         = @{}
    Tick         = 0
    IsAdmin      = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                       [Security.Principal.WindowsBuiltInRole]::Administrator)
}
$engineDir = $PSScriptRoot
if (-not $engineDir) { $engineDir = (Get-Location).Path }
$script:HE.LogDir = Join-Path $engineDir 'logs'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Test-HvncUnder([string]$Path, $Roots) {
    if (-not $Path) { return $false }
    foreach ($r in @($Roots)) {
        if (-not $r) { continue }
        $rr = $r.TrimEnd('\') + '\'
        if ($Path.StartsWith($rr, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Add-HvncReason($List, [string]$Sev, [string]$Text) {
    [void]$List.Add([pscustomobject]@{ S = $Sev; T = $Text })
}

function Get-HvncMaxLevel($List, [string]$Base) {
    $lvl = $Base
    foreach ($r in $List) { if ($script:HvncSev[$r.S] -gt $script:HvncSev[$lvl]) { $lvl = $r.S } }
    return $lvl
}

function Format-HvncReasons($List, [string]$Level, [string]$Signer) {
    $sorted = @($List | Sort-Object { - $script:HvncSev[$_.S] })
    $lines = foreach ($r in $sorted) { '[{0}] {1}' -f $script:HvncTag[$r.S], $r.T }
    $summary = $null
    $top = $sorted | Where-Object { $_.S -eq $Level } | Select-Object -First 1
    if ($top -and $Level -ne 'Green') { $summary = $top.T }
    elseif ($Level -eq 'Green' -and $Signer) { $summary = "Signed by $Signer" }
    elseif ($top) { $summary = $top.T }
    elseif ($Level -eq 'Gray') { $summary = 'Cannot read the program file (run as Administrator)' }
    [pscustomobject]@{ Summary = $summary; Text = ($lines -join "`r`n") }
}

function Get-HvncSignature([string]$Path) {
    $e = $script:HE.Sig[$Path]
    if ($e) { return $e }
    $e = [pscustomobject]@{ Status = 'Unknown'; Signer = $null }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $e.Status = [string]$s.Status
        if ($s.SignerCertificate) {
            $subj = $s.SignerCertificate.Subject
            if ($subj -match '^CN="([^"]+)"') { $e.Signer = $Matches[1] }
            elseif ($subj -match '^CN=([^,]+)') { $e.Signer = $Matches[1] }
            else { $e.Signer = $subj }

            # Get-AuthenticodeSignature reports a revoked certificate only as NotTrusted / UnknownError with a
            # localized message. Check the chain against the local revocation cache and Windows' list of distrusted
            # certificates instead (no network) and report 'Revoked' explicitly - the same check as
            # Native.SignerRevokedOffline in the exe. A broken signature (HashMismatch) is reported as such first.
            if ($e.Status -ne 'Valid' -and $e.Status -ne 'HashMismatch') {
                $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
                try {
                    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
                    $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
                    [void]$chain.Build($s.SignerCertificate)
                    foreach ($cs in $chain.ChainStatus) {
                        $bad = [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked -bor
                               [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::ExplicitDistrust
                        if ($cs.Status -band $bad) { $e.Status = 'Revoked'; break }
                    }
                } catch {}
                finally { $chain.Reset() }
            }
        }
    } catch { $e.Status = 'Unreadable' }
    $script:HE.Sig[$Path] = $e
    return $e
}

# ---------------------------------------------------------------------------
# User allow-list: trusted.json next to the scripts, { "C:\path\app.exe": "<sha256>" }
# ---------------------------------------------------------------------------
function Get-HvncTrustFile { Join-Path (Split-Path -Parent $script:HE.LogDir) 'trusted.json' }

function Read-HvncUserTrust {
    $file = Get-HvncTrustFile
    $stamp = $null
    if (Test-Path -LiteralPath $file) { $stamp = (Get-Item -LiteralPath $file).LastWriteTimeUtc.Ticks }
    if ($stamp -eq $script:HE.TrustStamp) { return }
    $script:HE.TrustStamp = $stamp
    $script:HE.Trust = @{}
    if ($stamp) {
        try {
            $obj = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in $obj.PSObject.Properties) { $script:HE.Trust[$p.Name.ToLowerInvariant()] = [string]$p.Value }
        } catch {}
    }
    $script:HE.Static = @{}   # re-evaluate every process with the new list
}

function Get-HvncFileHash([string]$Path) {
    $h = $script:HE.Hash[$Path]
    if ($h) { return $h }
    try { $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $h = '' }
    $script:HE.Hash[$Path] = $h
    return $h
}

function Test-HvncUserTrust([string]$Path) {
    $want = $script:HE.Trust[$Path.ToLowerInvariant()]
    if (-not $want) { return $false }
    return ((Get-HvncFileHash $Path) -eq $want)
}

function Add-HvncUserTrust([string]$Path) {
    $file = Get-HvncTrustFile
    $map = [ordered]@{}
    if (Test-Path -LiteralPath $file) {
        try {
            $obj = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
            foreach ($p in $obj.PSObject.Properties) { $map[$p.Name] = [string]$p.Value }
        } catch {}
    }
    $map[$Path] = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    ($map | ConvertTo-Json) | Set-Content -LiteralPath $file -Encoding UTF8
}

function Remove-HvncUserTrust([string]$Path) {
    $file = Get-HvncTrustFile
    if (-not (Test-Path -LiteralPath $file)) { return }
    $obj = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    $map = [ordered]@{}
    foreach ($p in $obj.PSObject.Properties) { if ($p.Name -ne $Path) { $map[$p.Name] = [string]$p.Value } }
    ($map | ConvertTo-Json) | Set-Content -LiteralPath $file -Encoding UTF8
}

function Get-HvncFileScan([string]$Path) {
    $e = $script:HE.FileScan[$Path]
    if ($e) { return $e }
    $r = [Hvnc.Native]::ScanFile($Path)
    $e = [pscustomobject]@{ Imports = @($r.Imports); Strings = @($r.Strings); Error = $r.Error }
    $script:HE.FileScan[$Path] = $e
    return $e
}

function Get-HvncIpScope([string]$Ip) {
    if ($Ip -match '^(127\.|::1$|0\.0\.0\.0$|::$|::ffff:127\.)') { return 'Loopback' }
    if ($Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fc|fd)') { return 'LAN' }
    return 'Internet'
}

function Write-HvncLog([string]$Line) {
    try {
        if (-not (Test-Path -LiteralPath $script:HE.LogDir)) { New-Item -ItemType Directory -Path $script:HE.LogDir -Force | Out-Null }
        $file = Join-Path $script:HE.LogDir ('hvnc-{0:yyyy-MM-dd}.log' -f (Get-Date))
        Add-Content -LiteralPath $file -Value $Line -Encoding UTF8
    } catch {}
}

# ---------------------------------------------------------------------------
# Per-process checks that do not change while the process lives (cached)
# ---------------------------------------------------------------------------
function Get-HvncProcStatic($P, $ByPid) {
    $procId = [int]$P.ProcessId
    $created = $P.CreationDate
    $ticks = 0
    if ($created) { $ticks = ([datetime]$created).Ticks }
    $key = '{0}|{1}' -f $procId, $ticks
    $cached = $script:HE.Static[$key]
    if ($cached) { return $cached }

    $name     = [string]$P.Name
    $baseName = ([IO.Path]::GetFileNameWithoutExtension($name)).ToLowerInvariant()
    $path     = [string]$P.ExecutablePath
    $cmd      = [string]$P.CommandLine
    $reasons  = New-Object System.Collections.ArrayList
    $signer   = $null
    $base     = 'Gray'

    if ($procId -eq 0 -or $procId -eq 4) {
        $base = 'Green'; $signer = 'Microsoft Windows (kernel)'
        Add-HvncReason $reasons Green 'Windows kernel process'
    }
    elseif ($path) {
        $sig = Get-HvncSignature $path
        $signer = $sig.Signer
        $userTrusted = $false
        if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'HashMismatch') { $userTrusted = Test-HvncUserTrust $path }
        if ($sig.Status -eq 'Valid') { $base = 'Green' }
        elseif (Test-HvncUnder $path @((Join-Path $env:ProgramFiles 'WindowsApps'))) {
            $base = 'Green'; $signer = 'Microsoft Store package'
            Add-HvncReason $reasons Green 'Microsoft Store app (package signature verified by Windows at install)'
        }
        elseif ($userTrusted) {
            $base = 'Green'; $signer = 'Trusted by you (file hash matches)'
            Add-HvncReason $reasons Green 'Not signed, but you marked this exact file as trusted'
        }
        elseif ($sig.Status -eq 'HashMismatch') {
            $base = 'Orange'
            Add-HvncReason $reasons Red 'Digital signature is BROKEN - the file was modified after it was signed'
        }
        elseif ($sig.Status -eq 'Revoked') {
            $base = 'Orange'
            Add-HvncReason $reasons Red 'The signing certificate was REVOKED or is blocked by Windows - often a stolen certificate used by malware'
        }
        else {
            $base = 'Orange'
            Add-HvncReason $reasons Orange ("Not digitally signed ({0})" -f $sig.Status)
        }

        $scan = Get-HvncFileScan $path
        $apis = @(@($scan.Imports) + @($scan.Strings) | Where-Object { $_ } | Select-Object -Unique)
        if ($apis.Count -gt 0) {
            if ($base -eq 'Green') {
                Add-HvncReason $reasons Green ("Can create desktops ({0}) - normal for signed browsers and sandboxed apps" -f ($apis -join ', '))
            } else {
                Add-HvncReason $reasons Red ("UNSIGNED program that can create hidden desktops ({0}) - core HVNC capability" -f ($apis -join ', '))
            }
        }
        if ($base -ne 'Green' -and (Test-HvncUnder $path $script:HvncWritableRoots)) {
            Add-HvncReason $reasons Orange 'Runs from a user-writable folder (your user folders such as Documents or Downloads, AppData, Temp, ProgramData)'
        }
        if ($baseName -eq 'mstsc' -and -not (Test-HvncUnder $path @("$env:windir\System32", "$env:windir\SysWOW64"))) {
            Add-HvncReason $reasons Red "mstsc.exe (Remote Desktop client) running outside System32: $path"
        }
        elseif ($script:HvncSystemNames -contains $baseName -and -not (Test-HvncUnder $path @($env:windir))) {
            Add-HvncReason $reasons Red ("Uses the name of a Windows system file ({0}) but runs from {1} - masquerading" -f $name, (Split-Path -Parent $path))
        }
    }
    else {
        Add-HvncReason $reasons Gray 'Cannot read the program file (protected process, or run as Administrator)'
    }

    # Browsers and Explorer: what HVNC launches on the hidden desktop
    $isBrowser  = $script:HvncBrowsers -contains $baseName
    $isExplorer = $baseName -eq 'explorer'
    $isMain     = $false
    $userData   = 'default'
    if ($isBrowser -and $cmd) {
        if ($baseName -eq 'firefox') {
            $isMain = $cmd -notmatch '-contentproc'
            if ($cmd -match '-profile\s+(?:"([^"]+)"|(\S+))') { $userData = "$($Matches[1])$($Matches[2])" }
        } else {
            $isMain = $cmd -notmatch '--type='
            if ($cmd -match '--user-data-dir=(?:"([^"]+)"|(\S+))') { $userData = "$($Matches[1])$($Matches[2])" }
        }
        # only the main browser process: its helper processes inherit the same switches
        if ($isMain -and $cmd -match '--remote-debugging-(port|pipe)') {
            Add-HvncReason $reasons Red 'Browser started with remote debugging ON - lets another program read its cookies and logged-in sessions'
        }
        if ($isMain -and $cmd -match '--headless') {
            Add-HvncReason $reasons Orange 'Browser running headless (no visible window)'
        }
        if ($isMain -and $userData -ne 'default' -and (Test-HvncUnder $userData $script:HvncTempRoots)) {
            Add-HvncReason $reasons Orange "Browser profile copied into a Temp folder ($userData) - HVNC clones browser profiles this way"
        }
    }
    if ($baseName -eq 'msedgewebview2' -and $cmd -match '--remote-debugging-(port|pipe)') {
        Add-HvncReason $reasons Orange 'WebView2 with remote debugging ON (usually a developer tool or app automation)'
    }

    # Parent process
    $parentText = $null
    $ppid = [int]$P.ParentProcessId
    $pp = $ByPid[$ppid]
    if ($pp -and $pp.CreationDate -and $created -and ([datetime]$pp.CreationDate) -le ([datetime]$created)) {
        $parentText = '{0} (PID {1})' -f $pp.Name, $ppid
        if ($isBrowser -or $isExplorer) {
            $pb = ([IO.Path]::GetFileNameWithoutExtension([string]$pp.Name)).ToLowerInvariant()
            if ($script:HvncLolbins -contains $pb) {
                Add-HvncReason $reasons Red ("{0} was started by {1} (a script / DLL host) - HVNC launches browsers and Explorer this way" -f $name, $pp.Name)
            } elseif ($pb -eq 'cmd') {
                Add-HvncReason $reasons Orange "$name was started from a command prompt"
            } elseif ($pp.ExecutablePath -and $pb -ne $baseName) {
                $psig = Get-HvncSignature ([string]$pp.ExecutablePath)
                if ($psig.Status -ne 'Valid') {
                    Add-HvncReason $reasons Red ("{0} was started by an UNSIGNED program: {1}" -f $name, $pp.ExecutablePath)
                }
            }
        }
    } elseif ($ppid -gt 0) {
        $parentText = "PID $ppid (already exited)"
    }

    $o = [pscustomobject]@{
        Key = $key; Pid = $procId; Name = $name; BaseName = $baseName; Path = $path; Cmd = $cmd
        Signer = $signer; Base = $base; Reasons = $reasons; ParentText = $parentText
        IsBrowser = $isBrowser; IsExplorer = $isExplorer; IsMain = $isMain; UserData = $userData; Created = $ticks
    }
    $script:HE.Static[$key] = $o
    return $o
}

# Unsigned DLLs from user folders loaded into browsers / Explorer (injection). Refreshed every ~30 s.
function Update-HvncModules($Targets) {
    $new = @{}
    foreach ($t in @($Targets)) {
        $bad = New-Object System.Collections.ArrayList
        $mods = $null
        try { $mods = (Get-Process -Id $t.Pid -ErrorAction Stop).Modules } catch {}
        if ($mods) {
            $exeDir = $null
            if ($t.Path) { $exeDir = Split-Path -Parent $t.Path }
            foreach ($m in $mods) {
                $fn = $null
                try { $fn = $m.FileName } catch {}
                if (-not $fn) { continue }
                if (Test-HvncUnder $fn $script:HvncTrustedRoots) { continue }
                if ($exeDir -and (Test-HvncUnder $fn @($exeDir))) { continue }
                if ((Get-HvncSignature $fn).Status -ne 'Valid') { [void]$bad.Add($fn) }
            }
        }
        $new[$t.Key] = $bad
    }
    $script:HE.Modules = $new
}

# ---------------------------------------------------------------------------
# Desktops
# ---------------------------------------------------------------------------
function Get-HvncDesktops($ByPid) {
    $items  = New-Object 'System.Collections.Generic.List[Hvnc.Item]'
    $owners = @{}
    foreach ($d in @([Hvnc.Native]::GetDesktops())) {
        $known  = $script:HvncKnownDesktops -contains $d
        $benign = $false
        foreach ($pat in $script:HvncBenignDesktops) { if ($d -match $pat) { $benign = $true } }

        $ownerLines = New-Object System.Collections.ArrayList
        if (-not $known) {
            $ow = [Hvnc.Native]::GetDesktopWindowOwners($d)
            if ($null -eq $ow) { [void]$ownerLines.Add('(could not open this desktop to list its windows)') }
            else {
                foreach ($k in @($ow.Keys)) {
                    $procId = [int]$k
                    $pn = '?'
                    if ($ByPid[$procId]) { $pn = $ByPid[$procId].Name }
                    [void]$ownerLines.Add(('{0} (PID {1}) - {2} window(s)' -f $pn, $procId, $ow[$k]))
                    if (-not $benign) {
                        if ($owners.ContainsKey($procId)) { $owners[$procId] += ", $d" } else { $owners[$procId] = $d }
                    }
                }
            }
        }

        if ($known)      { $lvl = 'Green'; $sum = 'Normal Windows desktop' }
        elseif ($benign) { $lvl = 'Green'; $sum = 'Browser sandbox desktop (normal for Chrome / Edge)' }
        else             { $lvl = 'Red';   $sum = 'NOT a normal Windows desktop - HVNC runs programs on hidden desktops like this' }

        $why = $sum
        if ($ownerLines.Count -gt 0) { $why += "`r`nPrograms with windows on it:`r`n  " + ($ownerLines -join "`r`n  ") }
        elseif (-not $known) { $why += "`r`nNo windows on it yet." }

        $items.Add([Hvnc.Item]@{
            Key = "D|$d"; Category = 'Desktop'; Level = $lvl; Process = $d; Desktop = $d
            Summary = $(if ($ownerLines.Count -gt 0 -and -not $known) { "$sum. Used by: " + ($ownerLines -join '; ') } else { $sum })
            Reasons = $why
        })
    }
    [pscustomobject]@{ Items = $items; Owners = $owners }
}

# ---------------------------------------------------------------------------
# Connections
# ---------------------------------------------------------------------------
function Update-HvncDns {
    try {
        foreach ($e in Get-DnsClientCache -ErrorAction Stop) {
            if ($e.Data -and $e.Entry) { $script:HE.Dns[[string]$e.Data] = [string]$e.Entry }
        }
    } catch {}
}

function Get-HvncConnections($ProcIndex) {
    if ($script:HE.Tick % 2 -eq 1) { Update-HvncDns }   # every second scan, like the exe
    $items = New-Object 'System.Collections.Generic.List[Hvnc.Item]'
    $byKey = @{}
    $all = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
    $listenPorts = @{}
    foreach ($c in $all) { if ([string]$c.State -eq 'Listen') { $listenPorts[[int]$c.LocalPort] = $true } }

    foreach ($c in $all) {
        $state = [string]$c.State
        if ($state -ne 'Listen' -and $state -ne 'Established' -and $state -ne 'SynSent') { continue }
        $lp = [int]$c.LocalPort; $rp = [int]$c.RemotePort
        $la = [string]$c.LocalAddress; $ra = [string]$c.RemoteAddress
        $procId = [int]$c.OwningProcess
        $pi = $ProcIndex[$procId]
        $plevel = 'Gray'
        if ($pi) { $plevel = $pi.Level }

        if ($state -eq 'Listen') {
            $dir = 'Listening'; $svcPort = $lp
            if ($la -match '^(127\.|::1$)') { $scope = 'Loopback' } else { $scope = 'Network' }
        } else {
            $scope = Get-HvncIpScope $ra
            if ($scope -eq 'Loopback') { continue }
            if ($listenPorts.ContainsKey($lp)) { $dir = 'Inbound'; $svcPort = $lp } else { $dir = 'Outbound'; $svcPort = $rp }
        }
        $port = $script:HvncPorts[$svcPort]

        $include = $false
        if ($port) { $include = $true }
        elseif (($plevel -eq 'Red' -or $plevel -eq 'Orange') -and $scope -ne 'Loopback') { $include = $true }
        # a weak port listening on this PC only (Selenium Grid, I2P, a dev server on 127.0.0.1:4444) is not worth a row
        if ($state -eq 'Listen' -and $scope -eq 'Loopback' -and (-not $port -or $port.Kind -eq 'Web' -or $port.Kind -eq 'Weak')) { $include = $false }
        if (-not $include) { continue }

        # one row per program + direction + remote address + port (local ports differ per socket)
        if ($state -eq 'Listen') { $ck = 'C|{0}|L|{1}:{2}' -f $procId, $la, $lp }
        else { $ck = 'C|{0}|{1}|{2}|{3}|{4}' -f $procId, $dir, $ra, $svcPort, $state }
        if ($byKey.ContainsKey($ck)) { $byKey[$ck].Count++; continue }

        $why = New-Object System.Collections.ArrayList
        $level = $plevel
        $kind = ''
        $svcName = ''
        if ($port) {
            $kind = $port.Kind; $svcName = $port.Name
            switch ($port.Kind) {
                'Malware' {
                    $level = 'Red'
                    Add-HvncReason $why Red ("Port {0} is used by {1} infrastructure" -f $svcPort, $port.Name)
                }
                'Weak' {
                    $level = Get-HvncMaxLevel @([pscustomobject]@{ S = 'Orange' }) $level
                    Add-HvncReason $why Orange ("Port {0} is the {1} port - but Selenium Grid, I2P and test servers use it too, so check which program this is" -f $svcPort, $port.Name)
                }
                'Rat' {
                    if ($plevel -eq 'Green') {
                        $level = Get-HvncMaxLevel @([pscustomobject]@{ S = 'Orange' }) $level
                        Add-HvncReason $why Orange ("Port {0} is a common {1} port (the program itself is signed)" -f $svcPort, $port.Name)
                    } else {
                        $level = 'Red'
                        Add-HvncReason $why Red ("Port {0} is a common {1} port and the program is not trusted" -f $svcPort, $port.Name)
                    }
                }
                'Remote' {
                    $level = Get-HvncMaxLevel @([pscustomobject]@{ S = 'Orange' }) $level
                    switch ($dir) {
                        'Inbound'   { Add-HvncReason $why Orange ("Someone is connected INTO this PC via {0}" -f $port.Name) }
                        'Listening' { Add-HvncReason $why Orange ("This PC accepts incoming {0} connections" -f $port.Name) }
                        default     { Add-HvncReason $why Orange ("This PC is connected out to a {0} service" -f $port.Name) }
                    }
                }
                'Web' {
                    if ($dir -ne 'Outbound') {
                        $level = Get-HvncMaxLevel @([pscustomobject]@{ S = 'Orange' }) $level
                        Add-HvncReason $why Orange ("This PC accepts HTTPS connections on port {0} - unusual for a home PC" -f $svcPort)
                    }
                }
            }
        } elseif ($state -eq 'Listen') {
            Add-HvncReason $why $plevel ("Untrusted program is listening for incoming connections on port {0}" -f $lp)
        } else {
            Add-HvncReason $why $plevel ("Untrusted program is talking to the {0} on port {1}" -f $scope, $rp)
        }

        if ($pi) { foreach ($line in ($pi.Reasons -split "`r`n")) { if ($line) { [void]$why.Add([pscustomobject]@{ S = 'Info'; T = $line; Raw = $true }) } } }

        $connLines = foreach ($r in $why) { if ($r.Raw) { $r.T } else { '[{0}] {1}' -f $script:HvncTag[$r.S], $r.T } }
        $top = $why | Where-Object { -not $_.Raw -and $_.S -eq $level } | Select-Object -First 1
        $summary = $null
        if ($top -and $level -ne 'Green') { $summary = $top.T }
        elseif ($pi) { $summary = $pi.Summary }

        if ($state -eq 'Listen') {
            $remote = ''
            if ($scope -eq 'Loopback') { $hostText = 'this PC only' } else { $hostText = 'open to the network' }
        } else {
            $remote = '{0}:{1}' -f $ra, $rp
            $hostText = $script:HE.Dns[$ra]
            if (-not $hostText) { $hostText = $scope }
        }

        $item = [Hvnc.Item]@{
            Key = $ck; Count = 1
            Category = 'Connection'; Level = $level; Pid = $procId
            Process = $(if ($pi) { $pi.Process } else { "PID $procId" })
            Path = $(if ($pi) { $pi.Path } else { $null })
            Signer = $(if ($pi) { $pi.Signer } else { $null })
            Parent = $(if ($pi) { $pi.Parent } else { $null })
            CommandLine = $(if ($pi) { $pi.CommandLine } else { $null })
            Desktop = $(if ($pi) { $pi.Desktop } else { $null })
            Direction = $dir; Local = ('{0}:{1}' -f $la, $lp); Remote = $remote; RemoteHost = $hostText
            Port = $svcPort; Service = $svcName; Kind = $kind; State = $state
            Summary = $summary; Reasons = ($connLines -join "`r`n")
        }
        $byKey[$ck] = $item
        $items.Add($item)
    }
    return $items
}

# ---------------------------------------------------------------------------
# Main scan
# ---------------------------------------------------------------------------
function New-HvncEvent([string]$Level, [string]$Message) {
    $e = [Hvnc.EventItem]@{ Time = (Get-Date); Level = $Level; Message = $Message }
    Write-HvncLog ('{0:yyyy-MM-dd HH:mm:ss} [{1,-10}] {2}' -f $e.Time, $e.LevelText, $Message)
    return $e
}

# ---------------------------------------------------------------------------
# Programs that start automatically (persistence): Run / RunOnce keys, Startup folders, scheduled tasks,
# automatic services. Read-only. Same colours and texts as the exe (StartupScan / Engine.StartupItem);
# the threat-data match exists only in the exe.
# ---------------------------------------------------------------------------
$script:HvncStartupHosts       = @('rundll32', 'regsvr32', 'mshta', 'wscript', 'cscript', 'powershell', 'pwsh', 'cmd')
$script:HvncStartupScriptHosts = @('mshta', 'wscript', 'cscript', 'powershell', 'pwsh')
$script:HvncPayloadRx = '(?:"([^"]+?\.(?:dll|exe|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|cpl|ocx))"|([^\s",]+?\.(?:dll|exe|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|cpl|ocx))(?=[\s,]|$))'

function Test-HvncRooted([string]$P) { return ($P -match '^[A-Za-z]:\\' -or $P.StartsWith('\\')) }

function Get-HvncLocatedFile([string]$File) {
    if (Test-HvncRooted $File) { return $File }
    $f = $File
    if (-not [IO.Path]::HasExtension($f)) { $f += '.exe' }
    $sys = Join-Path $env:windir "System32\$f"
    if ([IO.File]::Exists($sys)) { return $sys }
    return $f
}

function Resolve-HvncStartupTarget([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    try {
        $cmd = [Environment]::ExpandEnvironmentVariables($Command.Trim())
        if ($cmd.StartsWith('\??\')) { $cmd = $cmd.Substring(4) }
        $exe = $null; $cmdArgs = ''
        if ($cmd.StartsWith('"')) {
            $end = $cmd.IndexOf('"', 1)
            if ($end -lt 0) { $exe = $cmd.Trim('"') } else { $exe = $cmd.Substring(1, $end - 1); $cmdArgs = $cmd.Substring($end + 1).Trim() }
        } else {
            $words = $cmd.Split(' ')
            for ($i = $words.Count; $i -ge 1 -and -not $exe; $i--) {
                $cand = ($words[0..($i - 1)] -join ' ')
                if ((Test-HvncRooted $cand) -and ([IO.File]::Exists($cand) -or [IO.File]::Exists("$cand.exe"))) {
                    $exe = if ([IO.File]::Exists($cand)) { $cand } else { "$cand.exe" }
                    $cmdArgs = ($words | Select-Object -Skip $i) -join ' '
                }
            }
            if (-not $exe) {
                $take = 1
                for ($i = 0; $i -lt $words.Count; $i++) { if ($words[$i] -match '\.exe$') { $take = $i + 1; break } }
                $exe = ($words[0..($take - 1)] -join ' ')
                $cmdArgs = ($words | Select-Object -Skip $take) -join ' '
            }
        }
        if (-not $exe) { return $null }
        $exe = Get-HvncLocatedFile $exe
        $t = [pscustomobject]@{ Path = $exe; Host = $null; Inline = $false }
        $bn = [IO.Path]::GetFileNameWithoutExtension($exe)
        if ($script:HvncStartupHosts -contains $bn) {
            $t.Host = [IO.Path]::GetFileName($exe)
            $payload = $null; $first = $null
            foreach ($m in [regex]::Matches($cmdArgs, $script:HvncPayloadRx, 'IgnoreCase')) {
                $p = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
                $p = Get-HvncLocatedFile $p.Trim()
                if ([IO.File]::Exists($p)) { $payload = $p; break }
                if (-not $first -and (Test-HvncRooted $p)) { $first = $p }
            }
            if (-not $payload) { $payload = $first }
            if ($payload) { $t.Path = $payload }
            elseif ($script:HvncStartupScriptHosts -contains $bn -and -not [string]::IsNullOrWhiteSpace($cmdArgs)) { $t.Inline = $true }
            elseif ($bn -eq 'cmd' -and $cmdArgs -match '(^|\s)/[ck]\s') { $t.Inline = $true }
        }
        return $t
    } catch { return $null }
}

function Get-HvncStartupEntries {
    $list = New-Object System.Collections.ArrayList
    $add = { param($loc, $name, $cmd) if (-not [string]::IsNullOrWhiteSpace($cmd)) { [void]$list.Add([pscustomobject]@{ Location = $loc; Name = $name; Command = $cmd }) } }
    $runKeys = @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryHive]::LocalMachine)) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
            if ($hive -eq 'CurrentUser' -and $view -eq 'Registry32') { continue }
            try {
                $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
                foreach ($k in $runKeys) {
                    $key = $root.OpenSubKey($k)
                    if (-not $key) { continue }
                    $where = $(if ($k.EndsWith('RunOnce')) { 'RunOnce key' } else { 'Run key' }) +
                             $(if ($hive -eq 'CurrentUser') { ' (this user)' } elseif ($view -eq 'Registry32') { ' (all users, 32-bit)' } else { ' (all users)' })
                    foreach ($n in $key.GetValueNames()) {
                        $v = $key.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($v -is [string]) { & $add $where $(if ($n) { $n } else { '(default)' }) $v }
                    }
                    $key.Dispose()
                }
                $root.Dispose()
            } catch {}
        }
    }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch {}
    foreach ($f in @(@([Environment]::GetFolderPath('Startup'), 'Startup folder (this user)'), @([Environment]::GetFolderPath('CommonStartup'), 'Startup folder (all users)'))) {
        if (-not $f[0] -or -not (Test-Path -LiteralPath $f[0])) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $f[0] -File -Force -ErrorAction SilentlyContinue)) {
            if ($file.Name -eq 'desktop.ini') { continue }
            $cmd = '"' + $file.FullName + '"'
            if ($file.Extension -eq '.lnk' -and $shell) {
                try {
                    $sc = $shell.CreateShortcut($file.FullName)
                    $target = $sc.TargetPath
                    # Windows Installer "advertised" shortcut: TargetPath is only the icon file under %windir%\Installer
                    if ($target -and $target.StartsWith((Join-Path $env:windir 'Installer') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                        try {
                            $msi = New-Object -ComObject WindowsInstaller.Installer
                            $rec = $msi.GetType().InvokeMember('ShortcutTarget', 'GetProperty', $null, $msi, @($file.FullName))
                            $prod = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1))
                            $comp = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(3))
                            $real = $msi.GetType().InvokeMember('ComponentPath', 'GetProperty', $null, $msi, @($prod, $comp))
                            if ($real) { $target = $real }
                        } catch {}
                    }
                    if ($target) { $cmd = '"' + $target + '"' + $(if ($sc.Arguments) { ' ' + $sc.Arguments } else { '' }) }
                } catch {}
            }
            & $add $f[1] $file.Name $cmd
        }
    }
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            if ($t.State -eq 'Disabled') { continue }
            foreach ($a in @($t.Actions)) {
                if (-not $a.Execute) { continue }
                $cmd = '"' + $a.Execute.Trim().Trim('"') + '"' + $(if ($a.Arguments) { ' ' + $a.Arguments } else { '' })
                & $add 'Scheduled task' ($t.TaskPath + $t.TaskName) $cmd
            }
        }
    } catch {}
    try {
        foreach ($s in @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode = 'Auto'" -ErrorAction Stop)) {
            & $add 'Service (starts automatically)' $s.Name $s.PathName
        }
    } catch {}
    return , $list
}

function Get-HvncStartupItem($Entry) {
    $reasons = New-Object System.Collections.ArrayList
    $signer = $null
    $t = Resolve-HvncStartupTarget $Entry.Command
    $path = $null
    if ($t) { $path = $t.Path }
    if (-not $path) {
        $base = 'Gray'; Add-HvncReason $reasons Gray 'Could not tell which program this entry starts'
    } elseif (-not [IO.File]::Exists($path)) {
        $base = 'Gray'; Add-HvncReason $reasons Gray 'The file it starts does not exist - probably left over from an uninstalled program'
    } else {
        $self = Join-Path $engineDir 'AntiHVNC.exe'
        if ([IO.Path]::GetFileName($path) -eq 'AntiHVNC.exe' -and [IO.File]::Exists($self) -and (Get-HvncFileHash $path) -eq (Get-HvncFileHash $self)) {
            $base = 'Green'; $signer = 'HVNC Monitor (this program)'
            Add-HvncReason $reasons Green 'This monitor itself (Start with Windows)'
        } else {
            $sig = Get-HvncSignature $path
            $signer = $sig.Signer
            if ($sig.Status -eq 'Valid') { $base = 'Green' }
            elseif (Test-HvncUnder $path @((Join-Path $env:ProgramFiles 'WindowsApps'))) { $base = 'Green'; $signer = 'Microsoft Store package' }
            elseif ($sig.Status -ne 'HashMismatch' -and (Test-HvncUserTrust $path)) {
                $base = 'Green'; $signer = 'Trusted by you (file hash matches)'
                Add-HvncReason $reasons Green 'Not signed, but you marked this exact file as trusted'
            } elseif ($sig.Status -eq 'HashMismatch') {
                $base = 'Orange'; Add-HvncReason $reasons Red 'Starts automatically, and its digital signature is BROKEN - the file was modified after it was signed'
            } elseif ($sig.Status -eq 'Revoked') {
                $base = 'Orange'; Add-HvncReason $reasons Red 'Starts automatically, and its signing certificate was REVOKED or is blocked by Windows - often a stolen certificate used by malware'
            } else {
                $base = 'Orange'; Add-HvncReason $reasons Orange ("Starts automatically, but the program is not digitally signed ({0})" -f $sig.Status)
            }
            if ($base -ne 'Green') {
                $scan = Get-HvncFileScan $path
                $apis = @(@($scan.Imports) + @($scan.Strings) | Where-Object { $_ } | Select-Object -Unique)
                if ($apis.Count -gt 0) {
                    Add-HvncReason $reasons Red ("UNSIGNED program that starts automatically and can create hidden desktops ({0}) - core HVNC capability" -f ($apis -join ', '))
                }
                if (Test-HvncUnder $path $script:HvncWritableRoots) {
                    Add-HvncReason $reasons Orange 'Lives in a user-writable folder (your user folders such as Documents or Downloads, AppData, Temp, ProgramData) - where loaders hide'
                }
            }
        }
    }
    if ($t -and $t.Inline) {
        Add-HvncReason $reasons Orange ("Runs {0} with code written into the entry instead of a program file - a way to hide a loader" -f $t.Host)
    }
    $level = Get-HvncMaxLevel $reasons $base
    $fmt = Format-HvncReasons $reasons $level $signer
    $text = $fmt.Text
    if ($t -and $t.Host -and -not $t.Inline -and $t.Host -ne [IO.Path]::GetFileName($path)) { $text += "`r`nStarted through $($t.Host)" }
    [Hvnc.Item]@{
        Key = "S|$($Entry.Location)|$($Entry.Name)|$($Entry.Command)"; Category = 'Startup'; Level = $level
        Process = $Entry.Name; Path = $path; Signer = $signer; Location = $Entry.Location; CommandLine = $Entry.Command
        Summary = $fmt.Summary; Reasons = $text
    }
}

function Invoke-HvncScan {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $script:HE.Tick++
    $snap = New-Object Hvnc.Snapshot
    $snap.Time = Get-Date
    $snap.IsAdmin = $script:HE.IsAdmin
    $snap.First = ($script:HE.Tick -eq 1)

    if ($snap.First) {
        $snap.Events.Add((New-HvncEvent Gray ("Monitoring started. Administrator: {0}." -f $(if ($snap.IsAdmin) { 'yes' } else { 'no - some programs cannot be verified' }))))
    }

    Read-HvncUserTrust

    # 1. processes
    $raw =@(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $byPid = @{}
    foreach ($p in $raw) { $byPid[[int]$p.ProcessId] = $p }

    # 2. desktops
    $desk = Get-HvncDesktops $byPid

    # 3. static per-process checks
    $stat = @{}
    $newStatic = @{}
    foreach ($p in $raw) {
        $s = Get-HvncProcStatic $p $byPid
        $stat[$s.Pid] = $s
        $newStatic[$s.Key] = $s
    }
    $script:HE.Static = $newStatic

    # 4. DLL injection check for browsers / explorer every 10 scans
    if ($script:HE.Tick % 10 -eq 1) {
        Update-HvncModules @($stat.Values | Where-Object { $_.IsBrowser -or $_.IsExplorer })
    }

    # 5. checks that compare processes with each other
    $dyn = @{}
    $addDyn = {
        param($procId, $sev, $text)
        if (-not $dyn[$procId]) { $dyn[$procId] = New-Object System.Collections.ArrayList }
        Add-HvncReason $dyn[$procId] $sev $text
    }
    $plainExplorers = @($stat.Values | Where-Object {
            $_.IsExplorer -and $_.Cmd -and $_.Cmd -notmatch '/factory|-Embedding|/separate' } | Sort-Object Created)
    if ($plainExplorers.Count -gt 1) {
        foreach ($s in $plainExplorers[1..($plainExplorers.Count - 1)]) {
            & $addDyn $s.Pid 'Orange' 'Extra explorer.exe instance - HVNC starts its own Explorer on the hidden desktop'
        }
    }
    $groups = @{}
    foreach ($s in $stat.Values) {
        if ($s.IsBrowser -and $s.IsMain) {
            $k = '{0}|{1}' -f $s.BaseName, $s.UserData.ToLowerInvariant()
            if (-not $groups[$k]) { $groups[$k] = New-Object System.Collections.ArrayList }
            [void]$groups[$k].Add($s)
        }
    }
    $newDup = @{}
    foreach ($k in $groups.Keys) {
        $g = @($groups[$k] | Sort-Object Created)
        if ($g.Count -lt 2) { continue }
        foreach ($s in $g[1..($g.Count - 1)]) {
            $n = 1 + [int]$script:HE.DupSeen[$s.Key]
            $newDup[$s.Key] = $n
            if ($n -ge 2) {
                & $addDyn $s.Pid 'Red' ("Second copy of {0} running on the SAME browser profile ({1}) - HVNC uses this to reuse your logged-in sessions" -f $s.Name, $s.UserData)
            }
        }
    }
    $script:HE.DupSeen = $newDup

    # 6. process items
    $procIndex = @{}
    foreach ($s in $stat.Values) {
        $reasons = New-Object System.Collections.ArrayList
        foreach ($r in $s.Reasons) { [void]$reasons.Add($r) }
        $deskName = $null
        if ($desk.Owners.ContainsKey($s.Pid)) {
            $deskName = $desk.Owners[$s.Pid]
            Add-HvncReason $reasons Red "Has windows on the HIDDEN desktop '$deskName' - this is exactly how HVNC works"
        }
        if ($dyn[$s.Pid]) { foreach ($r in $dyn[$s.Pid]) { [void]$reasons.Add($r) } }
        $mods = $script:HE.Modules[$s.Key]
        if ($mods) { foreach ($m in $mods) { Add-HvncReason $reasons Red "Unsigned DLL from a user folder is loaded inside $($s.Name): $m (possible injection)" } }

        $level = Get-HvncMaxLevel $reasons $s.Base
        $fmt = Format-HvncReasons $reasons $level $s.Signer
        $item = [Hvnc.Item]@{
            Key = "P|$($s.Key)"; Category = 'Process'; Level = $level; Pid = $s.Pid; Process = $s.Name
            Path = $s.Path; Signer = $s.Signer; Parent = $s.ParentText; CommandLine = $s.Cmd; Desktop = $deskName
            Summary = $fmt.Summary; Reasons = $fmt.Text
        }
        $snap.Processes.Add($item)
        $procIndex[$s.Pid] = $item
    }

    # 7. connections
    foreach ($c in (Get-HvncConnections $procIndex)) { $snap.Connections.Add($c) }
    foreach ($d in $desk.Items) { $snap.Desktops.Add($d) }

    # 7b. programs that start automatically (every ~30 scans; read-only)
    if ($null -eq $script:HE.StartupItems -or $script:HE.Tick % 30 -eq 1 -or $script:HE.StartupTrust -ne $script:HE.TrustStamp) {
        $script:HE.StartupTrust = $script:HE.TrustStamp
        $items = New-Object System.Collections.ArrayList
        foreach ($e in (Get-HvncStartupEntries)) { try { [void]$items.Add((Get-HvncStartupItem $e)) } catch {} }
        $script:HE.StartupItems = $items
    }
    foreach ($i in $script:HE.StartupItems) { $snap.Startup.Add($i) }

    # 8. counts and health
    foreach ($i in $snap.Processes) {
        switch ($i.Level) { 'Red' { $snap.ProcRed++ } 'Orange' { $snap.ProcOrange++ } 'Gray' { $snap.ProcGray++ } default { $snap.ProcGreen++ } }
    }
    foreach ($i in $snap.Connections) {
        switch ($i.Level) { 'Red' { $snap.ConnRed++ } 'Orange' { $snap.ConnOrange++ } 'Gray' { $snap.ConnGray++ } default { $snap.ConnGreen++ } }
        if ($i.Kind -eq 'Remote' -or $i.Kind -eq 'Rat' -or $i.Kind -eq 'Malware') { $snap.RemoteAccess++ }
        if ($i.Port -eq 443) {
            $snap.Web443 += $i.Count
            switch ($i.Level) { 'Green' { $snap.Web443Trusted += $i.Count } 'Red' { $snap.Web443Red += $i.Count } 'Orange' { $snap.Web443Orange += $i.Count } }
        }
    }
    $snap.HiddenDesktops = @($snap.Desktops | Where-Object { $_.Level -eq 'Red' }).Count
    $snap.StartupRed = @($snap.Startup | Where-Object { $_.Level -eq 'Red' }).Count
    $snap.StartupOrange = @($snap.Startup | Where-Object { $_.Level -eq 'Orange' }).Count

    $redTotal = $snap.ProcRed + $snap.ConnRed + $snap.HiddenDesktops + $snap.StartupRed
    $orangeTotal = $snap.ProcOrange + $snap.ConnOrange + $snap.StartupOrange
    if ($redTotal -gt 0) {
        $snap.Health = 'Red'; $snap.Headline = 'DANGER - suspicious activity found'
    } elseif ($orangeTotal -gt 0) {
        $snap.Health = 'Orange'
        $prog = $snap.ProcOrange + $snap.ConnOrange
        if ($prog -eq 0 -and $snap.StartupOrange -gt 0) {
            $snap.Headline = 'ATTENTION - {0} {1} unknown (see the Startup tab)' -f $snap.StartupOrange, $(if ($snap.StartupOrange -eq 1) { 'startup entry is' } else { 'startup entries are' })
        } elseif ($snap.StartupOrange -gt 0) { $snap.Headline = 'ATTENTION - some programs and startup entries are unknown' }
        else { $snap.Headline = 'ATTENTION - some programs are unknown' }
    } else {
        $snap.Health = 'Green'; $snap.Headline = 'OK - no signs of HVNC or unknown remote access'
    }
    $parts = @(
        ('{0} hidden desktop(s)' -f $snap.HiddenDesktops),
        ('{0} suspicious' -f ($snap.ProcRed + $snap.ConnRed + $snap.StartupRed)),
        $(if ($snap.StartupOrange -gt 0) {
                '{0} unknown ({1} programs / connections, {2} startup)' -f ($snap.ProcOrange + $snap.ConnOrange + $snap.StartupOrange), ($snap.ProcOrange + $snap.ConnOrange), $snap.StartupOrange
            } else { '{0} unknown' -f ($snap.ProcOrange + $snap.ConnOrange) }),
        ('{0} connections on 443 ({1} trusted)' -f $snap.Web443, $snap.Web443Trusted),
        ('{0} remote-access' -f $snap.RemoteAccess)
    )
    $snap.Subline = $parts -join '   |   '
    if ($snap.ProcGray -gt 0 -and -not $snap.IsAdmin) {
        $snap.Subline += ("`n{0} programs could not be checked - restart as Administrator for a full check." -f $snap.ProcGray)
    }

    # 9. events for anything that newly became orange or red
    foreach ($it in @(@($snap.Desktops) + @($snap.Processes) + @($snap.Connections) + @($snap.Startup))) {
        if ($it.Level -ne 'Red' -and $it.Level -ne 'Orange') { continue }
        if ($it.Category -eq 'Connection') { $ek = 'C|{0}|{1}|{2}' -f $it.Pid, $it.Port, $it.Direction } else { $ek = $it.Key }
        $prev = $script:HE.PrevLevels[$ek]
        if (-not $prev -or $script:HvncSev[$it.Level] -gt $script:HvncSev[$prev]) {
            $script:HE.PrevLevels[$ek] = $it.Level
            switch ($it.Category) {
                'Desktop'    { $msg = "Hidden desktop '{0}': {1}" -f $it.Process, $it.Summary }
                'Startup'    { $msg = "Starts automatically - {0} '{1}': {2}" -f $it.Location, $it.Process, $it.Summary }
                'Connection' { $msg = '{0} (PID {1}) {2} {3} {4}: {5}' -f $it.Process, $it.Pid, $it.Direction.ToLower(), $it.ServiceText, $it.Remote, $it.Summary }
                default      { $msg = '{0} (PID {1}): {2}' -f $it.Process, $it.Pid, $it.Summary }
            }
            $snap.Events.Add((New-HvncEvent $it.Level $msg))
        }
    }
    $hiddenNow = @{}
    foreach ($d in $snap.Desktops) { if ($d.Level -eq 'Red') { $hiddenNow[$d.Process] = $true } }
    foreach ($name in @($script:HE.PrevHidden.Keys)) {
        if (-not $hiddenNow.ContainsKey($name)) {
            $snap.Events.Add((New-HvncEvent Green "Hidden desktop '$name' was closed"))
            $script:HE.PrevLevels.Remove("D|$name")
        }
    }
    $script:HE.PrevHidden = $hiddenNow

    $sw.Stop()
    $snap.ScanMs = $sw.Elapsed.TotalMilliseconds
    return $snap
}
