using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace AntiHvnc
{
    /*  Detection engine. It only reads system state; it never changes anything and never sends anything
        over the network.

        Colour levels used everywhere:
          Green  = trusted (valid digital signature, nothing odd)
          Orange = unknown / untrusted (unsigned, remote-access port in use, unusual but not proof of malware)
          Red    = suspicious (matches an HVNC / RAT behaviour)
          Gray   = could not be verified (usually: run as Administrator)

        Checks (see HVNC-notes.md for where each one comes from):
          * hidden desktops (CreateDesktop) and the processes with windows on them (SetThreadDesktop)
          * executables that can create desktops; unsigned ones are red
          * browser / explorer started by script or DLL hosts, or by unsigned programs
          * a second browser instance on the same profile, browser profile cloned into Temp
          * browsers with remote debugging enabled (cookie / session theft)
          * extra explorer.exe instances
          * Windows system file names running from the wrong folder (incl. mstsc.exe outside System32)
          * unsigned DLLs from user folders loaded into browsers / explorer (injection)
          * connections on 443 and on remote-access / known RAT / PureHVNC ports
          * programs that start automatically (Run keys, Startup folders, scheduled tasks, services)       */
    public sealed class Engine
    {
        // ------------------------------------------------------------------ configuration
        public sealed class PortInfo { public string Name, Kind; }

        /// Kind: Web = HTTPS (where HVNC / C2 traffic hides), Remote = legitimate remote-desktop tools,
        /// Rat = default ports of common RATs that ship HVNC modules, Weak = an attack-tool default that legitimate software
        /// also uses (Orange at most), Malware = ports seen only for HVNC C2.
        public static readonly Dictionary<int, PortInfo> Ports = BuildPorts();

        private static Dictionary<int, PortInfo> BuildPorts()
        {
            var d = new Dictionary<int, PortInfo>();
            void Add(string name, string kind, params int[] ports) { foreach (var p in ports) d[p] = new PortInfo { Name = name, Kind = kind }; }
            Add("HTTPS", "Web", 443);
            Add("HTTPS alt", "Web", 8443);
            Add("RDP Remote Desktop", "Remote", 3389);
            Add("VNC", "Remote", 5800, 5900, 5901, 5902, 5903);
            Add("TeamViewer", "Remote", 5938);
            Add("AnyDesk", "Remote", 6568, 7070);
            Add("RustDesk", "Remote", 21115, 21116, 21117, 21118, 21119);
            Add("Radmin", "Remote", 4899);
            Add("WinRM (PowerShell remoting)", "Remote", 5985, 5986);
            Add("SSH", "Remote", 22);
            Add("PureRAT / PureHVNC C2", "Malware", 56001, 56002, 56003);
            Add("Remcos RAT default", "Rat", 2404);
            Add("Quasar RAT default", "Rat", 4782);
            // Weak = a RAT / attack-tool default that legitimate software also uses (4444: Selenium Grid, I2P, test servers):
            // Orange at most, never Red on its own
            Add("Metasploit / Meterpreter default", "Weak", 4444);
            Add("njRAT default", "Rat", 5552);
            Add("AsyncRAT / VenomRAT default", "Rat", 6606, 7707, 8808);
            Add("XWorm default", "Rat", 7000);
            return d;
        }

        private static readonly string[] KnownDesktops = { "Default", "Winlogon", "Disconnect", "Screen-saver" };
        private static readonly Regex[] BenignDesktops = { new Regex("^sbox_alternate_desktop", RegexOptions.IgnoreCase) };   // Chromium sandbox
        private static readonly HashSet<string> Browsers = Set("chrome", "msedge", "brave", "firefox", "opera", "vivaldi", "iexplore");
        private static readonly HashSet<string> Lolbins = Set("rundll32", "regsvr32", "mshta", "wscript", "cscript", "powershell", "pwsh",
            "msiexec", "installutil", "regasm", "regsvcs", "msbuild", "cmstp", "odbcconf");
        private static readonly HashSet<string> SystemNames = Set("svchost", "lsass", "services", "wininit", "winlogon", "csrss", "smss", "spoolsv",
            "taskhostw", "sihost", "ctfmon", "dllhost", "rundll32", "conhost", "runtimebroker", "mstsc", "explorer", "regsvr32", "mshta",
            "wscript", "cscript", "dwm", "fontdrvhost", "lsaiso", "wuauclt", "userinit", "taskmgr", "searchindexer");

        private static HashSet<string> Set(params string[] s) => new HashSet<string>(s, StringComparer.OrdinalIgnoreCase);

        private static string Env(string n) => Environment.GetEnvironmentVariable(n);
        private static readonly string WinDir = Env("windir");
        private static readonly string UserProfile = Env("USERPROFILE");
        // the whole user profile (AppData, Documents, Downloads, Desktop, ...), Temp, ProgramData and Public: any program
        // running as the user can write there
        private static readonly string[] WritableRoots = { UserProfile, Env("LOCALAPPDATA"), Env("APPDATA"), Env("TEMP"), Env("ProgramData"), Env("PUBLIC") };
        // the narrower set for the exited-parent loader rule, which can be Red: unsigned CLIs and portable tools elsewhere in
        // the profile (scoop shims, cargo / go bin folders, a tools folder) often open a browser and quit, so they must not count there
        private static readonly string[] LoaderRoots = { Env("LOCALAPPDATA"), Env("APPDATA"), Env("TEMP"), Env("ProgramData"), Env("PUBLIC"),
            Combine(UserProfile, "Downloads"), Combine(UserProfile, "Desktop") };
        private static readonly string[] TempRoots = { Env("TEMP"), Combine(Env("LOCALAPPDATA"), "Temp"), Combine(WinDir, "Temp") };
        private static readonly string[] TrustedRoots = { WinDir, Env("ProgramFiles"), Env("ProgramFiles(x86)") };
        private static readonly string[] WindowsAppsRoot = { Combine(Env("ProgramFiles"), "WindowsApps") };
        private static readonly string[] SystemDirs = { Combine(WinDir, "System32"), Combine(WinDir, "SysWOW64") };

        private static string Combine(string a, string b) => string.IsNullOrEmpty(a) ? null : System.IO.Path.Combine(a, b);

        private static readonly Dictionary<string, int> Sev = new Dictionary<string, int> { { "Green", 0 }, { "Gray", 1 }, { "Orange", 2 }, { "Red", 3 }, { "Info", -1 } };
        private static readonly Dictionary<string, string> Tag = new Dictionary<string, string> { { "Green", "OK" }, { "Gray", "UNVERIFIED" }, { "Orange", "UNKNOWN" }, { "Red", "SUSPICIOUS" } };

        private const RegexOptions RI = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly Regex RxFirefoxProfile = new Regex(@"-profile\s+(?:""([^""]+)""|(\S+))", RI);
        private static readonly Regex RxUserDataDir = new Regex(@"--user-data-dir=(?:""([^""]+)""|(\S+))", RI);
        private static readonly Regex RxRemoteDebug = new Regex(@"--remote-debugging-(port|pipe)", RI);
        private static readonly Regex RxHeadless = new Regex(@"--headless", RI);
        private static readonly Regex RxContentProc = new Regex(@"-contentproc", RI);
        private static readonly Regex RxType = new Regex(@"--type=", RI);
        private static readonly Regex RxExplorerHelper = new Regex(@"/factory|-Embedding|/separate", RI);
        private static readonly Regex RxLoopback = new Regex(@"^(127\.|::1$|0\.0\.0\.0$|::$|::ffff:127\.)", RI);
        private static readonly Regex RxLan = new Regex(@"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fc|fd)", RI);
        private static readonly Regex RxLocalListen = new Regex(@"^(127\.|::1$)", RI);

        // ------------------------------------------------------------------ state
        public string BaseDir { get; }
        public string LogDir { get; }
        public string TrustFile { get; }
        public bool IsAdmin { get; }

        private readonly ConcurrentDictionary<string, Native.SigResult> _sig = new ConcurrentDictionary<string, Native.SigResult>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, Native.PeResult> _fileScan = new ConcurrentDictionary<string, Native.PeResult>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, string> _hash = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private Dictionary<string, ProcStatic> _static = new Dictionary<string, ProcStatic>();
        private Dictionary<string, List<string>> _modules = new Dictionary<string, List<string>>();
        private Dictionary<string, int> _dupSeen = new Dictionary<string, int>();
        private readonly Dictionary<string, string> _dns = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _prevLevels = new Dictionary<string, string>();
        private HashSet<string> _prevHidden = new HashSet<string>();
        private Dictionary<string, string> _trust = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private long _trustStamp = -1;
        private ThreatIntel _intel = ThreatIntel.Empty;
        private long _intelStamp = -1;
        private int _tick;

        /// <summary>Known attacker servers currently loaded (intel.json + intel.local.json).</summary>
        public ThreatIntel Intel => _intel;
        private readonly object _logLock = new object();

        public Engine(string baseDir)
        {
            BaseDir = baseDir;
            LogDir = System.IO.Path.Combine(baseDir, "logs");
            TrustFile = System.IO.Path.Combine(baseDir, "trusted.json");
            using (var id = WindowsIdentity.GetCurrent())
                IsAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        // ------------------------------------------------------------------ helpers
        private sealed class Reason
        {
            public string S, T; public bool Raw;
            public Reason(string s, string t, bool raw = false) { S = s; T = t; Raw = raw; }
        }

        private sealed class ProcStatic
        {
            public string Key, Name, BaseName, Path, Cmd, Signer, Base, ParentText, UserData = "default";
            public int Pid;
            public long Created;
            public bool IsBrowser, IsExplorer, IsMain;
            public List<Reason> Reasons = new List<Reason>();
        }

        private static bool Under(string path, IEnumerable<string> roots)
        {
            if (string.IsNullOrEmpty(path)) return false;
            foreach (var r in roots)
            {
                if (string.IsNullOrEmpty(r)) continue;
                if (path.StartsWith(r.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static string MaxLevel(IEnumerable<Reason> list, string level)
        {
            foreach (var r in list) if (Sev[r.S] > Sev[level]) level = r.S;
            return level;
        }

        private static void Format(List<Reason> list, string level, string signer, out string summary, out string text)
        {
            var sorted = list.Select((r, i) => new { r, i }).OrderByDescending(x => Sev[x.r.S]).ThenBy(x => x.i).Select(x => x.r).ToList();
            text = string.Join("\r\n", sorted.Select(r => r.Raw ? r.T : "[" + Tag[r.S] + "] " + r.T));
            var top = sorted.FirstOrDefault(r => !r.Raw && r.S == level);
            if (top != null && level != "Green") summary = top.T;
            else if (level == "Green" && !string.IsNullOrEmpty(signer)) summary = "Signed by " + signer;
            else if (top != null) summary = top.T;
            else if (level == "Gray") summary = "Cannot read the program file (run as Administrator)";
            else summary = null;
        }

        private static string BaseNameOf(string name) => System.IO.Path.GetFileNameWithoutExtension(name ?? "").ToLowerInvariant();

        private Native.SigResult Signature(string path) => _sig.GetOrAdd(path, Native.VerifySignature);
        private Native.PeResult FileScan(string path) => _fileScan.GetOrAdd(path, Native.ScanFile);

        public string FileHash(string path) => _hash.GetOrAdd(path, p =>
        {
            try
            {
                using (var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sha = SHA256.Create())
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
            }
            catch { return ""; }
        });

        /// <summary>True when the process now running under the row's PID is still the program the row describes
        /// (same file name, and same path when both are known).</summary>
        public static bool IsSameProgram(string runningName, string runningPath, Item row)
        {
            string want = System.IO.Path.GetFileNameWithoutExtension(row.Process ?? "");
            if (!string.Equals(runningName, want, StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.IsNullOrEmpty(runningPath) && !string.IsNullOrEmpty(row.Path))
                return string.Equals(runningPath, row.Path, StringComparison.OrdinalIgnoreCase);
            return true;
        }

        public static string ComputeHash(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }

        private static string IpScope(string ip)
        {
            if (RxLoopback.IsMatch(ip)) return "Loopback";
            if (RxLan.IsMatch(ip)) return "LAN";
            return "Internet";
        }

        private void Log(string line)
        {
            try
            {
                lock (_logLock)
                {
                    Directory.CreateDirectory(LogDir);
                    File.AppendAllText(System.IO.Path.Combine(LogDir, "hvnc-" + DateTime.Now.ToString("yyyy-MM-dd") + ".log"),
                        line + Environment.NewLine, new UTF8Encoding(false));
                }
            }
            catch { }
        }

        // ------------------------------------------------------------------ user allow-list (trusted.json: { "C:\\path\\app.exe": "<sha256>" })
        private void ReadUserTrust()
        {
            long stamp = File.Exists(TrustFile) ? File.GetLastWriteTimeUtc(TrustFile).Ticks : 0;
            if (stamp == _trustStamp) return;
            var trust = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (stamp != 0)
            {
                // unreadable right now (e.g. being written): keep the old list and try again on the next scan
                try { foreach (var kv in TrustJson.Read(TrustFile)) trust[kv.Key] = kv.Value; }
                catch { return; }
            }
            _trust = trust;
            _trustStamp = stamp;   // only after a successful read
            _static = new Dictionary<string, ProcStatic>();   // re-evaluate every process with the new list
        }

        private static readonly int SelfPid = Process.GetCurrentProcess().Id;
        private static readonly string SelfPath = Process.GetCurrentProcess().MainModule.FileName;
        private string _selfHash;

        /// <summary>This process, or another copy of exactly the same AntiHVNC.exe file (e.g. the elevated restart).</summary>
        private bool IsSelf(Native.RawProcess p)
        {
            if (p.Pid == SelfPid) return true;
            if (string.IsNullOrEmpty(p.Path) || !string.Equals(System.IO.Path.GetFileName(p.Path), System.IO.Path.GetFileName(SelfPath), StringComparison.OrdinalIgnoreCase))
                return false;
            if (_selfHash == null) _selfHash = FileHash(SelfPath);
            return _selfHash.Length > 0 && string.Equals(FileHash(p.Path), _selfHash, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>One entry of the user's trusted-programs list, with whether the file still matches.</summary>
        public sealed class TrustedProgram
        {
            public string Path, Sha256, Status;
            /// <summary>True when the file exists and has the same SHA256 as when it was trusted.</summary>
            public bool Matches;
        }

        /// <summary>Reads trusted.json and checks every entry against the file on disk (fresh hash, not cached).</summary>
        public List<TrustedProgram> ListUserTrust() => ListUserTrust(out _);

        /// <summary>As above; <paramref name="error"/> says why trusted.json could not be read (null when fine or absent).</summary>
        public List<TrustedProgram> ListUserTrust(out string error)
        {
            error = null;
            var list = new List<TrustedProgram>();
            if (!File.Exists(TrustFile)) return list;
            List<KeyValuePair<string, string>> entries;
            try { entries = TrustJson.Read(TrustFile); }
            catch (Exception ex) { error = ex.Message; return list; }
            if (entries.Count == 0)
            {
                // the reader skips what it cannot parse: a file with content but no entries is damaged, not empty
                string text;
                try { text = File.ReadAllText(TrustFile).Trim(); } catch (Exception ex) { error = ex.Message; return list; }
                if (text.Length > 0 && System.Text.RegularExpressions.Regex.Replace(text, @"\s", "") != "{}")
                    error = "it is not in the expected format";
                return list;
            }
            foreach (var kv in entries)
            {
                var t = new TrustedProgram { Path = kv.Key, Sha256 = kv.Value };
                if (!File.Exists(kv.Key)) t.Status = "File not found - nothing is trusted at this path now";
                else
                {
                    string h;
                    try { h = ComputeHash(kv.Key); } catch { h = null; }
                    if (h == null) t.Status = "File cannot be read";
                    else if (string.Equals(h, kv.Value, StringComparison.OrdinalIgnoreCase)) { t.Matches = true; t.Status = "Trusted (file unchanged)"; }
                    else t.Status = "File CHANGED since you trusted it - it is not trusted any more";
                }
                list.Add(t);
            }
            return list;
        }

        private bool IsUserTrusted(string path) =>
            _trust.TryGetValue(path, out var want) && !string.IsNullOrEmpty(want) &&
            string.Equals(FileHash(path), want, StringComparison.OrdinalIgnoreCase);

        public void AddUserTrust(string path)
        {
            var map = File.Exists(TrustFile) ? TrustJson.Read(TrustFile) : new List<KeyValuePair<string, string>>();
            map.RemoveAll(kv => string.Equals(kv.Key, path, StringComparison.OrdinalIgnoreCase));
            map.Add(new KeyValuePair<string, string>(path, ComputeHash(path)));
            TrustJson.Write(TrustFile, map);
        }

        public void RemoveUserTrust(string path)
        {
            if (!File.Exists(TrustFile)) return;
            var map = TrustJson.Read(TrustFile);
            map.RemoveAll(kv => string.Equals(kv.Key, path, StringComparison.OrdinalIgnoreCase));
            TrustJson.Write(TrustFile, map);
        }

        // ------------------------------------------------------------------ per-process checks that do not change while the process lives (cached)
        private ProcStatic GetStatic(Native.RawProcess p, Dictionary<int, Native.RawProcess> byPid)
        {
            string key = p.Pid + "|" + p.Created;
            if (_static.TryGetValue(key, out var cached)) return cached;

            var s = new ProcStatic
            {
                Key = key, Pid = p.Pid, Name = p.Name, BaseName = BaseNameOf(p.Name), Path = p.Path, Cmd = p.CommandLine,
                Created = p.Created, Base = "Gray"
            };
            var reasons = s.Reasons;

            if (p.Pid == 0 || p.Pid == 4)
            {
                s.Base = "Green"; s.Signer = "Microsoft Windows (kernel)";
                reasons.Add(new Reason("Green", "Windows kernel process"));
            }
            else if (IsSelf(p))
            {
                // This monitor mentions CreateDesktop / SetThreadDesktop in its own code, so the file scan would flag it.
                s.Base = "Green"; s.Signer = "HVNC Monitor (this program)";
                reasons.Add(new Reason("Green", "This monitor itself (same file as the running copy)"));
            }
            else if (!string.IsNullOrEmpty(p.Path))
            {
                var sig = Signature(p.Path);
                s.Signer = sig.Signer;
                bool userTrusted = sig.Status != "Valid" && sig.Status != "HashMismatch" && IsUserTrusted(p.Path);
                if (sig.Status == "Valid") s.Base = "Green";
                else if (Under(p.Path, WindowsAppsRoot))
                {
                    s.Base = "Green"; s.Signer = "Microsoft Store package";
                    reasons.Add(new Reason("Green", "Microsoft Store app (package signature verified by Windows at install)"));
                }
                else if (userTrusted)
                {
                    s.Base = "Green"; s.Signer = "Trusted by you (file hash matches)";
                    reasons.Add(new Reason("Green", "Not signed, but you marked this exact file as trusted"));
                }
                else if (sig.Status == "HashMismatch")
                {
                    s.Base = "Orange";
                    reasons.Add(new Reason("Red", "Digital signature is BROKEN - the file was modified after it was signed"));
                }
                else if (sig.Status == "Revoked")
                {
                    s.Base = "Orange";
                    reasons.Add(new Reason("Red", "The signing certificate was REVOKED or is blocked by Windows - often a stolen certificate used by malware"));
                }
                else
                {
                    s.Base = "Orange";
                    reasons.Add(new Reason("Orange", "Not digitally signed (" + sig.Status + ")"));
                }

                var scan = FileScan(p.Path);
                var apis = scan.Imports.Concat(scan.Strings).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToList();
                if (apis.Count > 0)
                {
                    if (s.Base == "Green")
                        reasons.Add(new Reason("Green", "Can create desktops (" + string.Join(", ", apis) + ") - normal for signed browsers and sandboxed apps"));
                    else
                        reasons.Add(new Reason("Red", "UNSIGNED program that can create hidden desktops (" + string.Join(", ", apis) + ") - core HVNC capability"));
                }
                if (s.Base != "Green" && Under(p.Path, WritableRoots))
                    reasons.Add(new Reason("Orange", "Runs from a user-writable folder (your user folders such as Documents or Downloads, AppData, Temp, ProgramData)"));

                if (s.BaseName == "mstsc" && !Under(p.Path, SystemDirs))
                    reasons.Add(new Reason("Red", "mstsc.exe (Remote Desktop client) running outside System32: " + p.Path));
                else if (SystemNames.Contains(s.BaseName) && !Under(p.Path, new[] { WinDir }))
                    reasons.Add(new Reason("Red", "Uses the name of a Windows system file (" + p.Name + ") but runs from " +
                        System.IO.Path.GetDirectoryName(p.Path) + " - masquerading"));
            }
            else
            {
                reasons.Add(new Reason("Gray", "Cannot read the program file (protected process, or run as Administrator)"));
            }

            // Browsers and Explorer: what HVNC launches on the hidden desktop
            s.IsBrowser = Browsers.Contains(s.BaseName);
            s.IsExplorer = s.BaseName == "explorer";
            string cmd = p.CommandLine;
            if (s.IsBrowser && !string.IsNullOrEmpty(cmd))
            {
                Match m;
                if (s.BaseName == "firefox")
                {
                    s.IsMain = !RxContentProc.IsMatch(cmd);
                    m = RxFirefoxProfile.Match(cmd);
                }
                else
                {
                    s.IsMain = !RxType.IsMatch(cmd);
                    m = RxUserDataDir.Match(cmd);
                }
                if (m.Success) s.UserData = m.Groups[1].Value + m.Groups[2].Value;

                // only the main browser process: its helper processes inherit the same switches
                if (s.IsMain && RxRemoteDebug.IsMatch(cmd))
                    reasons.Add(new Reason("Red", "Browser started with remote debugging ON - lets another program read its cookies and logged-in sessions"));
                if (s.IsMain && RxHeadless.IsMatch(cmd))
                    reasons.Add(new Reason("Orange", "Browser running headless (no visible window)"));
                if (s.IsMain && s.UserData != "default" && Under(s.UserData, TempRoots))
                    reasons.Add(new Reason("Orange", "Browser profile copied into a Temp folder (" + s.UserData + ") - HVNC clones browser profiles this way"));
            }
            if (s.BaseName == "msedgewebview2" && !string.IsNullOrEmpty(cmd) && RxRemoteDebug.IsMatch(cmd))
                reasons.Add(new Reason("Orange", "WebView2 with remote debugging ON (usually a developer tool or app automation)"));

            // Parent process: still running, or (when the process-start watcher runs) remembered after it exited -
            // a loader that starts a browser and quits within a second is exactly what HVNC does
            if (byPid.TryGetValue(p.ParentPid, out var pp) && pp.Created > 0 && p.Created > 0 && pp.Created <= p.Created)
            {
                s.ParentText = pp.Name + " (PID " + p.ParentPid + ")";
                if (s.IsBrowser || s.IsExplorer) ParentRules(s, p.Name, pp.Name, pp.Path, exited: false, reasons);
            }
            else if (p.ParentPid > 0)
            {
                var gone = _watcher?.FindParent(p.ParentPid, p.Created);
                // only a parent the watcher saw EXIT (a protected parent that still runs is not "gone")
                if (gone != null && gone.GoneUtc.HasValue && gone.Pid != p.Pid)
                {
                    s.ParentText = gone.Name + " (PID " + p.ParentPid + ", already exited)";
                    if (s.IsBrowser || s.IsExplorer) ParentRules(s, p.Name, gone.Name, gone.Path, exited: true, reasons, gone);
                }
                else s.ParentText = "PID " + p.ParentPid + " (already exited)";
            }

            _static[key] = s;
            return s;
        }

        /// <summary>Rules for what started a browser or Explorer. <paramref name="exited"/>: the parent is only known
        /// from the process-start watcher's history (it has already exited).</summary>
        private void ParentRules(ProcStatic s, string childName, string parentName, string parentPath, bool exited, List<Reason> reasons,
                                 ProcessStart parentRecord = null)
        {
            string pb = BaseNameOf(parentName);
            string gone = exited ? " (it has already exited)" : "";
            if (Lolbins.Contains(pb))
                reasons.Add(new Reason("Red", childName + " was started by " + parentName + " (a script / DLL host)" + gone + " - HVNC launches browsers and Explorer this way"));
            else if (pb == "cmd")
                reasons.Add(new Reason("Orange", childName + " was started from a command prompt" + gone));
            else if (!string.IsNullOrEmpty(parentPath) && pb != s.BaseName)
            {
                if (!exited)
                {
                    if (Signature(parentPath).Status != "Valid")
                        reasons.Add(new Reason("Red", childName + " was started by an UNSIGNED program: " + parentPath));
                    return;
                }
                bool exists = File.Exists(parentPath);
                var r = ExitedParentReason(childName, parentPath,
                    signedAtStart: parentRecord?.SignedAtStart,
                    fileExists: exists,
                    signedNow: exists && Signature(parentPath).Status == "Valid",
                    // a process already running when watching began has no real lifetime: never "loader-like"
                    lifetime: parentRecord == null || parentRecord.Initial ? null : parentRecord.Lifetime,
                    inUserFolder: Under(parentPath, LoaderRoots));
                if (r != null) reasons.Add(new Reason(r.Item1, r.Item2));
            }
        }

        /// <summary>Loader-like parents live this short (malware loaders start the browser and quit at once;
        /// installers that open the browser at the end of setup run much longer).</summary>
        public static readonly TimeSpan LoaderLifetime = TimeSpan.FromSeconds(5);

        /// <summary>
        /// Reason for a browser / Explorer whose (non-script) parent has already exited, or null when it is fine.
        /// Red only for a loader-like parent: unsigned or self-deleted, AND it lived less than 5 s, AND it ran from a
        /// user folder. Any of those missing (e.g. a setup program that opened the browser after a minute) is Orange.
        /// A parent seen as validly signed while its file existed is never flagged, even if the file is gone later.
        /// </summary>
        public static Tuple<string, string> ExitedParentReason(string childName, string parentPath, bool? signedAtStart,
                                                               bool fileExists, bool signedNow, TimeSpan? lifetime, bool inUserFolder)
        {
            bool? signed = signedAtStart ?? (fileExists ? signedNow : (bool?)null);
            if (signed == true) return null;
            bool loaderLike = inUserFolder && lifetime.HasValue && lifetime.Value < LoaderLifetime;
            if (signed == false)
                return loaderLike
                    ? Tuple.Create("Red", childName + " was started by an UNSIGNED program (it has already exited): " + parentPath +
                                          " - it ran for under " + (int)LoaderLifetime.TotalSeconds + " s from a user folder, like a malware loader")
                    : Tuple.Create("Orange", childName + " was started by an unsigned program that has since exited: " + parentPath);
            // signature unknown: the file was deleted before it could be checked
            return loaderLike
                ? Tuple.Create("Red", childName + " was started by a program that ran for under " + (int)LoaderLifetime.TotalSeconds +
                                      " s from a user folder and then DELETED its own file: " + parentPath + " - typical of a malware loader")
                : Tuple.Create("Orange", childName + " was started by a program that has since exited and whose file is gone: " + parentPath);
        }

        // ------------------------------------------------------------------ process-start watcher (short-lived processes)
        private volatile ProcessStartWatcher _watcher;

        /// <summary>True while process starts are being recorded (window mode, or --report with --watch-seconds).</summary>
        public bool WatchingStarts => _watcher != null;
        public bool UsingStartEvents => _watcher?.UsingStartEvents == true;

        /// <summary>Starts recording process starts: 250 ms polling, plus Windows' start events when Administrator.
        /// Never throws: if the watcher cannot start, the monitor simply works without it.</summary>
        public void StartProcessWatch()
        {
            if (_watcher != null) return;
            // remember the signature of programs from user folders while their file still exists (loaders delete themselves)
            // (a file already gone counts as unknown, not unsigned: the check runs a moment after the start)
            var w = new ProcessStartWatcher(path => !Under(path, WritableRoots) || !File.Exists(path) ? (bool?)null : Signature(path).Status == "Valid");
            try
            {
                w.Start(tryStartEvents: IsAdmin);
                _watcher = w;
            }
            catch (Exception) { w.Dispose(); }
            SetUploadWatch(WatchUploads);
        }

        public void StopProcessWatch()
        {
            var w = _watcher;
            _watcher = null;
            w?.Dispose();
            StopUploadWatch();
        }

        /// <summary>
        /// Turns the screen-streaming check on or off while the monitor runs (Settings). It only runs when the user
        /// turned it on, as Administrator, and while process starts are being watched: it changes system state a
        /// little (Windows' per-connection byte counters), which is undone when it stops.
        /// </summary>
        public void SetUploadWatch(bool on)
        {
            WatchUploads = on;
            lock (_uploadLock)
            {
                if (!on || !IsAdmin || _watcher == null) { StopUploadWatch(); return; }
                if (_upload != null) return;
                var u = new UploadMonitor(CountLoopbackUploads);
                try { u.Start(); _upload = u; }
                catch (Exception) { u.Dispose(); }
            }
        }

        private void StopUploadWatch()
        {
            UploadMonitor u;
            lock (_uploadLock)
            {
                u = _upload;
                _upload = null;
            }
            u?.Dispose();   // outside the lock: Dispose waits for the sampling thread
        }

        private readonly object _uploadLock = new object();
        private volatile UploadMonitor _upload;

        /// <summary>The user turned on the screen-streaming check (Settings, or --watch-uploads). Off by default.</summary>
        public bool WatchUploads { get; set; }

        /// <summary>Testing only (--count-loopback-uploads): the simulator streams over loopback, which is normally ignored.</summary>
        public bool CountLoopbackUploads { get; set; }

        /// <summary>True when upload rates are being measured (Administrator, window or --watch-seconds mode).</summary>
        public bool MeasuringUploads => _upload?.Available == true;

        /// <summary>Reason for a steady upload from a program that is not validly signed: Red when the program already
        /// has a Red finding (e.g. windows on a hidden desktop), otherwise Orange.</summary>
        public static Tuple<string, string> SteadyUploadReason(SteadyUpload up, bool otherRedFinding)
        {
            if (up == null) return null;
            string text = "Steady upload of about " + Math.Round(up.AverageBytesPerSecond / 1024) + " KB/s for " + (int)up.Seconds +
                          " s from this program that is not validly signed - like a screen being streamed (HVNC sends the hidden desktop's picture this way). " +
                          "Backups, file sync and home servers can look like this too: if you know this program, trust it";
            return Tuple.Create(otherRedFinding ? "Red" : "Orange", text);
        }

        /// <summary>
        /// Programs that started and exited between two scans, so no scan ever saw them. Only the unusual ones are
        /// reported (unsigned, or their file is already gone), as INFO lines in the alerts timeline with what started
        /// them and what they started.
        /// </summary>
        private const int MaxShortLivedPerScan = 10;

        private void ReportShortLived(Snapshot snap, Dictionary<string, ProcStatic> before, Dictionary<string, ProcStatic> now)
        {
            var watcher = _watcher;
            if (watcher == null) return;
            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);   // one line per program per scan
            int shown = 0, more = 0;
            foreach (var r in watcher.TakeExited())
            {
                string key = r.Pid + "|" + r.Created;
                if (before.ContainsKey(key) || now.ContainsKey(key) || string.IsNullOrEmpty(r.Path)) continue;
                if (r.SignedAtStart == true) continue;   // before the dedupe, so a signed copy cannot hide an unsigned one
                if (!paths.Add(r.Path)) continue;
                string note;
                if (!File.Exists(r.Path)) note = r.SignedAtStart == false ? "not signed, and its file is already deleted" : "its file is already deleted";
                else if (Under(r.Path, WindowsAppsRoot) || Signature(r.Path).Status == "Valid" || IsUserTrusted(r.Path)) continue;
                else note = "not signed";
                if (shown >= MaxShortLivedPerScan) { more++; continue; }
                shown++;

                double secs = r.Lifetime.HasValue ? Math.Max(0, r.Lifetime.Value.TotalSeconds) : 0;
                var parent = watcher.FindParent(r.ParentPid, r.Created);
                var kids = watcher.ChildrenOf(r);
                string msg = "Short-lived program ran: " + r.Name + " (PID " + r.Pid + ", about " + Math.Max(0.3, Math.Round(secs, 1)) + " s) from " +
                             System.IO.Path.GetDirectoryName(r.Path) + " - " + note +
                             "; started by " + (parent != null ? parent.Name + " (PID " + parent.Pid + ")" : "PID " + r.ParentPid) +
                             (kids.Count > 0 ? "; it started " + string.Join(", ", kids.Select(k => k.Name + " (PID " + k.Pid + ")")) : "");
                snap.Events.Add(NewEvent("Gray", msg));
            }
            if (more > 0)
                snap.Events.Add(NewEvent("Gray", "... and " + more + " more short-lived unsigned program(s) since the last scan (see the log)."));
        }

        // Unsigned DLLs from user folders loaded into browsers / Explorer (injection). Refreshed every ~30 s.
        private void UpdateModules(IEnumerable<ProcStatic> targets)
        {
            var result = new Dictionary<string, List<string>>();
            var memory = new Dictionary<string, List<Native.HiddenImage>>();
            var incomplete = new HashSet<string>();
            foreach (var t in targets)
            {
                var bad = new List<string>();
                try
                {
                    using (var proc = Process.GetProcessById(t.Pid))
                    {
                        string exeDir = string.IsNullOrEmpty(t.Path) ? null : System.IO.Path.GetDirectoryName(t.Path);
                        foreach (ProcessModule m in proc.Modules)
                        {
                            string fn;
                            try { fn = m.FileName; } catch { continue; }
                            if (string.IsNullOrEmpty(fn) || Under(fn, TrustedRoots)) continue;
                            if (exeDir != null && Under(fn, new[] { exeDir })) continue;
                            if (Signature(fn).Status != "Valid") bad.Add(fn);
                        }
                    }
                }
                catch { }
                result[t.Key] = bad;

                // program images in memory with no file behind them (reflective injection / manual mapping)
                try
                {
                    // unreadable (protected / not admin): nothing to report
                    var hidden = Native.FindHiddenImages(t.Pid, out string memError);
                    if (hidden.Count > 0) memory[t.Key] = hidden;
                    if (memError == Native.TooFragmented) incomplete.Add(t.Key);
                }
                catch { }
            }
            _modules = result;
            _hiddenImages = memory;
            _memoryIncomplete = incomplete;
        }

        private Dictionary<string, List<Native.HiddenImage>> _hiddenImages = new Dictionary<string, List<Native.HiddenImage>>();
        private HashSet<string> _memoryIncomplete = new HashSet<string>();

        /// <summary>
        /// A program image in memory with no file is Red only with a second sign: some of it is writable AND executable
        /// (classic injection), or the process has another Red finding. Otherwise Orange: some security / EDR,
        /// anti-cheat, accessibility and copy-protection tools map images like this too - and they stay mapped, so
        /// "still there later" is deliberately NOT a reason to turn red.
        /// </summary>
        public static string HiddenImageLevel(bool writableAndExecutable, bool otherRedFinding) =>
            writableAndExecutable || otherRedFinding ? "Red" : "Orange";

        /// <summary>Reasons for program images found in memory without a file (at most 3 listed, then a count).</summary>
        internal static IEnumerable<Tuple<string, string>> HiddenImageReasons(string processName, IList<Native.HiddenImage> images, bool otherRedFinding)
        {
            foreach (var img in images.Take(3))
            {
                string level = HiddenImageLevel(img.WritableAndExecutable, otherRedFinding);
                string where = " inside " + processName + ": a program image at 0x" + img.Address.ToString("X") + " (" +
                               Math.Max(1, img.ExecutableBytes / 1024) + " KB, " + img.Protection + ")";
                yield return Tuple.Create(level, level == "Red"
                    ? "Program code is running from memory that belongs to NO file" + where +
                      " - the footprint of injected code (reflective DLL injection), how HVNC modules get into browsers"
                    : "Program code in memory that belongs to no file" + where +
                      " - often injected code, but some security, anti-cheat, accessibility and copy-protection tools do this too; check which security software is installed");
            }
            if (images.Count > 3)
                yield return Tuple.Create(images.Skip(3).Any(i => HiddenImageLevel(i.WritableAndExecutable, otherRedFinding) == "Red") ? "Red" : "Orange",
                                          "... and " + (images.Count - 3) + " more program image(s) without a file in " + processName);
        }

        // ------------------------------------------------------------------ desktops
        private List<Item> GetDesktops(Dictionary<int, Native.RawProcess> byPid, Dictionary<int, string> owners)
        {
            var items = new List<Item>();
            foreach (var d in Native.GetDesktops())
            {
                bool known = KnownDesktops.Contains(d, StringComparer.OrdinalIgnoreCase);
                bool benign = BenignDesktops.Any(rx => rx.IsMatch(d));
                var ownerLines = new List<string>();
                if (!known)
                {
                    var ow = Native.GetDesktopWindowOwners(d);
                    if (ow == null) ownerLines.Add("(could not open this desktop to list its windows)");
                    else
                    {
                        foreach (var kv in ow)
                        {
                            string pn = byPid.TryGetValue(kv.Key, out var rp) ? rp.Name : "?";
                            ownerLines.Add(pn + " (PID " + kv.Key + ") - " + kv.Value + " window(s)");
                            if (!benign) owners[kv.Key] = owners.TryGetValue(kv.Key, out var prev) ? prev + ", " + d : d;
                        }
                    }
                }

                string lvl, sum;
                if (known) { lvl = "Green"; sum = "Normal Windows desktop"; }
                else if (benign) { lvl = "Green"; sum = "Browser sandbox desktop (normal for Chrome / Edge)"; }
                else { lvl = "Red"; sum = "NOT a normal Windows desktop - HVNC runs programs on hidden desktops like this"; }

                string why = sum;
                if (ownerLines.Count > 0) why += "\r\nPrograms with windows on it:\r\n  " + string.Join("\r\n  ", ownerLines);
                else if (!known) why += "\r\nNo windows on it yet.";

                items.Add(new Item
                {
                    Key = "D|" + d, Category = "Desktop", Level = lvl, Process = d, Desktop = d,
                    Summary = ownerLines.Count > 0 && !known ? sum + ". Used by: " + string.Join("; ", ownerLines) : sum,
                    Reasons = why
                });
            }
            return items;
        }

        // ------------------------------------------------------------------ threat data (known C2 servers)
        /// <summary>Reloads intel.json / intel.local.json when either file changed. Cheap enough to call every scan.</summary>
        public void ReloadIntelIfChanged()
        {
            long stamp = ThreatIntel.Stamp(BaseDir);
            if (stamp == _intelStamp) return;
            _intelStamp = stamp;
            _intel = ThreatIntel.Load(BaseDir);
        }

        /// <summary>Files larger than this are not fingerprinted for the threat-data check (malware samples are small).</summary>
        private const long MaxIntelHashBytes = 100L * 1024 * 1024;

        /// <summary>SHA256 for the threat-data check, or null for unreadable or very large files. Cached per path.</summary>
        private string IntelHash(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            if (_hash.TryGetValue(path, out var cached)) return cached.Length > 0 ? cached : null;
            try { if (new FileInfo(path).Length > MaxIntelHashBytes) return null; } catch { return null; }
            var h = FileHash(path);
            return h.Length > 0 ? h : null;
        }

        private static IEnumerable<Reason> FileHitReasons(ThreatIntel.Hit hit, string prefix = null)
        {
            yield return new Reason(hit.Level, (prefix ?? "") + hit.Describe());
            if (!string.IsNullOrEmpty(hit.Ref)) yield return new Reason("Info", "Threat report: " + hit.Ref, true);
        }

        // ------------------------------------------------------------------ loaded drivers (LOLDrivers check)
        private List<Item> _driverItems = new List<Item>();
        private ThreatIntel _driverIntel;

        /// <summary>Full paths of the kernel drivers that are running now (WMI Win32_SystemDriver, works without admin).</summary>
        internal static List<string> GetRunningDriverPaths()
        {
            var list = new List<string>();
            try
            {
                using (var q = new ManagementObjectSearcher("SELECT PathName FROM Win32_SystemDriver WHERE State = 'Running'"))
                using (var res = q.Get())
                    foreach (ManagementObject o in res)
                        using (o)
                        {
                            var p = NormalizeDriverPath(o["PathName"] as string);
                            if (p != null) list.Add(p);
                        }
            }
            catch { }
            return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        /// <summary>Turns "\??\C:\x.sys", "\SystemRoot\System32\drivers\x.sys" or "System32\drivers\x.sys" into a normal path.</summary>
        internal static string NormalizeDriverPath(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return null;
            p = p.Trim().Trim('"');
            if (p.StartsWith(@"\??\")) p = p.Substring(4);
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = System.IO.Path.Combine(WinDir ?? @"C:\Windows", p.Substring(12));
            else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase)) p = System.IO.Path.Combine(WinDir ?? @"C:\Windows", p);
            return System.IO.Path.IsPathRooted(p) ? p : null;
        }

        private void UpdateDrivers()
        {
            var items = new List<Item>();
            if (_intel.DriverCount > 0)
            {
                foreach (var path in GetRunningDriverPaths())
                {
                    var hit = _intel.MatchFile(IntelHash(path));
                    if (hit == null || hit.Kind == "malware" && hit.Level != "Red") continue;
                    var reasons = FileHitReasons(hit).ToList();
                    string name = System.IO.Path.GetFileName(path);
                    var sig = Signature(path);
                    items.Add(new Item
                    {
                        Key = "V|" + path, Category = "Driver", Level = hit.Level, Process = name, Path = path,
                        Signer = sig.Signer, Summary = hit.Describe(),
                        Reasons = string.Join("\r\n", reasons.Select(r => r.Raw ? r.T : "[" + Tag[r.S] + "] " + r.T)),
                        Threat = hit.Describe(), ThreatLevel = hit.Level
                    });
                }
            }
            _driverItems = items;
            _driverIntel = _intel;
        }

        // ------------------------------------------------------------------ startup entries (persistence)
        private volatile List<Item> _startupItems;
        private ThreatIntel _startupIntel;
        private long _startupTrust = long.MinValue;
        private Task _startupTask;

        /// <summary>Startup entries: read synchronously the first time (so a one-shot --report has them), then refreshed
        /// in the background every ~30 scans and after the threat data or trust list changed.</summary>
        private List<Item> GetStartupItems()
        {
            bool due = _startupItems == null || _tick % 30 == 1 || !ReferenceEquals(_startupIntel, _intel) || _startupTrust != _trustStamp;
            if (_startupItems == null)
            {
                _startupIntel = _intel; _startupTrust = _trustStamp;
                _startupItems = BuildStartupItems(StartupScan.Collect());
            }
            else if (due && (_startupTask == null || _startupTask.IsCompleted))
            {
                _startupIntel = _intel; _startupTrust = _trustStamp;
                _startupTask = Task.Run(() => { var items = BuildStartupItems(StartupScan.Collect()); _startupItems = items; });
            }
            return _startupItems;
        }

        internal List<Item> BuildStartupItems(IEnumerable<StartupEntry> entries)
        {
            var items = new List<Item>();
            foreach (var e in entries)
            {
                try { items.Add(StartupItem(e)); } catch (Exception) { }
            }
            return items;
        }

        internal Item StartupItem(StartupEntry e)
        {
            var reasons = new List<Reason>();
            string baseLevel, signer = null, threat = null, threatLevel = null;
            var t = StartupScan.ResolveTarget(e.Command, File.Exists, SystemDirs[0]);
            string path = t?.Path;
            if (string.IsNullOrEmpty(path))
            {
                baseLevel = "Gray";
                reasons.Add(new Reason("Gray", "Could not tell which program this entry starts"));
            }
            else if (!File.Exists(path))
            {
                baseLevel = "Gray";
                reasons.Add(new Reason("Gray", "The file it starts does not exist - probably left over from an uninstalled program"));
            }
            else if (IsSelfFile(path))
            {
                baseLevel = "Green"; signer = "HVNC Monitor (this program)";
                reasons.Add(new Reason("Green", "This monitor itself (Start with Windows)"));
            }
            else
            {
                var sig = Signature(path);
                signer = sig.Signer;
                if (sig.Status == "Valid") baseLevel = "Green";
                else if (Under(path, WindowsAppsRoot)) { baseLevel = "Green"; signer = "Microsoft Store package"; }
                else if (sig.Status != "HashMismatch" && IsUserTrusted(path))
                {
                    baseLevel = "Green"; signer = "Trusted by you (file hash matches)";
                    reasons.Add(new Reason("Green", "Not signed, but you marked this exact file as trusted"));
                }
                else if (sig.Status == "HashMismatch")
                {
                    baseLevel = "Orange";
                    reasons.Add(new Reason("Red", "Starts automatically, and its digital signature is BROKEN - the file was modified after it was signed"));
                }
                else if (sig.Status == "Revoked")
                {
                    baseLevel = "Orange";
                    reasons.Add(new Reason("Red", "Starts automatically, and its signing certificate was REVOKED or is blocked by Windows - often a stolen certificate used by malware"));
                }
                else
                {
                    baseLevel = "Orange";
                    reasons.Add(new Reason("Orange", "Starts automatically, but the program is not digitally signed (" + sig.Status + ")"));
                }

                if (baseLevel != "Green")
                {
                    var scan = FileScan(path);
                    var apis = scan.Imports.Concat(scan.Strings).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToList();
                    if (apis.Count > 0)
                        reasons.Add(new Reason("Red", "UNSIGNED program that starts automatically and can create hidden desktops (" + string.Join(", ", apis) + ") - core HVNC capability"));
                    if (Under(path, WritableRoots))
                        reasons.Add(new Reason("Orange", "Lives in a user-writable folder (your user folders such as Documents or Downloads, AppData, Temp, ProgramData) - where loaders hide"));
                }
                if (_intel.FileCount > 0)
                {
                    var hit = _intel.MatchFile(IntelHash(path));
                    if (hit != null)
                    {
                        reasons.AddRange(FileHitReasons(hit));
                        threat = hit.Describe(); threatLevel = hit.Level;
                    }
                }
            }
            if (t != null && t.Inline)
                reasons.Add(new Reason("Orange", "Runs " + t.Host + " with code written into the entry instead of a program file - a way to hide a loader"));
            else if (t?.Host != null && !string.Equals(t.Host, System.IO.Path.GetFileName(path), StringComparison.OrdinalIgnoreCase))
                reasons.Add(new Reason("Info", "Started through " + t.Host, true));

            string level = MaxLevel(reasons, baseLevel);
            Format(reasons, level, signer, out string summary, out string text);
            return new Item
            {
                Key = "S|" + e.Location + "|" + e.Name + "|" + e.Command, Category = "Startup", Level = level,
                Process = e.Name, Path = path, Signer = signer, Location = e.Location, CommandLine = e.Command,
                Summary = summary, Reasons = text, Threat = threat, ThreatLevel = threatLevel
            };
        }

        /// <summary>The same AntiHVNC.exe file as the running monitor (its own Start with Windows task).</summary>
        private bool IsSelfFile(string path)
        {
            if (!string.Equals(System.IO.Path.GetFileName(path), System.IO.Path.GetFileName(SelfPath), StringComparison.OrdinalIgnoreCase)) return false;
            if (_selfHash == null) _selfHash = FileHash(SelfPath);
            return _selfHash.Length > 0 && string.Equals(FileHash(path), _selfHash, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Used by tests and by the update button to swap in a freshly downloaded list.</summary>
        public void SetIntel(ThreatIntel intel)
        {
            _intel = intel ?? ThreatIntel.Empty;
            _intelStamp = ThreatIntel.Stamp(BaseDir);
        }

        // ------------------------------------------------------------------ connections
        private void UpdateDns()
        {
            try
            {
                var scope = new ManagementScope(@"root\StandardCimv2");
                using (var q = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Entry, Data FROM MSFT_DNSClientCache")))
                using (var res = q.Get())
                {
                    foreach (ManagementObject o in res)
                    {
                        using (o)
                        {
                            var data = o["Data"] as string;
                            var entry = o["Entry"] as string;
                            if (!string.IsNullOrEmpty(data) && !string.IsNullOrEmpty(entry)) _dns[data] = entry;
                        }
                    }
                }
            }
            catch { }
        }

        private List<Item> GetConnections(Dictionary<int, Item> procIndex)
        {
            if (_tick % 2 == 1) UpdateDns();
            var items = new List<Item>();
            var byKey = new Dictionary<string, Item>();
            var all = Native.GetTcpConnections();
            var listenPorts = new HashSet<int>(all.Where(c => c.State == "Listen").Select(c => c.LocalPort));

            foreach (var c in all)
            {
                string state = c.State;
                if (state != "Listen" && state != "Established" && state != "SynSent") continue;
                int lp = c.LocalPort, rp = c.RemotePort;
                string la = c.LocalAddress, ra = c.RemoteAddress;
                int pid = c.Pid;
                procIndex.TryGetValue(pid, out var pi);
                string plevel = pi?.Level ?? "Gray";

                string dir, scope; int svcPort;
                if (state == "Listen")
                {
                    dir = "Listening"; svcPort = lp;
                    scope = RxLocalListen.IsMatch(la) ? "Loopback" : "Network";
                }
                else
                {
                    scope = IpScope(ra);
                    if (scope == "Loopback") continue;
                    if (listenPorts.Contains(lp)) { dir = "Inbound"; svcPort = lp; } else { dir = "Outbound"; svcPort = rp; }
                }
                Ports.TryGetValue(svcPort, out var port);

                // known attacker server? (threat data from ThreatFox / Feodo Tracker, compared locally)
                ThreatIntel.Hit hit = null;
                if (state != "Listen")
                {
                    _dns.TryGetValue(ra, out var dnsName);
                    hit = _intel.Match(ra, rp, dnsName);
                }

                bool include = hit != null || port != null || ((plevel == "Red" || plevel == "Orange") && scope != "Loopback");
                // a weak port listening on this PC only (Selenium Grid, I2P, a dev server on 127.0.0.1:4444) is not worth a row
                if (state == "Listen" && scope == "Loopback" && (port == null || port.Kind == "Web" || port.Kind == "Weak")) include = false;
                if (!include) continue;

                // one row per program + direction + remote address + port (local ports differ per socket)
                string ck = state == "Listen" ? "C|" + pid + "|L|" + la + ":" + lp : "C|" + pid + "|" + dir + "|" + ra + "|" + svcPort + "|" + state;
                if (byKey.TryGetValue(ck, out var existing)) { existing.Count++; continue; }

                var why = new List<Reason>();
                string level = plevel, kind = "", svcName = "";
                if (port != null)
                {
                    kind = port.Kind; svcName = port.Name;
                    switch (port.Kind)
                    {
                        case "Malware":
                            level = "Red";
                            why.Add(new Reason("Red", "Port " + svcPort + " is used by " + port.Name + " infrastructure"));
                            break;
                        case "Rat":
                            if (plevel == "Green")
                            {
                                level = MaxLevel(new[] { new Reason("Orange", "") }, level);
                                why.Add(new Reason("Orange", "Port " + svcPort + " is a common " + port.Name + " port (the program itself is signed)"));
                            }
                            else
                            {
                                level = "Red";
                                why.Add(new Reason("Red", "Port " + svcPort + " is a common " + port.Name + " port and the program is not trusted"));
                            }
                            break;
                        case "Weak":
                            level = MaxLevel(new[] { new Reason("Orange", "") }, level);
                            why.Add(new Reason("Orange", "Port " + svcPort + " is the " + port.Name + " port - but Selenium Grid, I2P and test servers use it too, so check which program this is"));
                            break;
                        case "Remote":
                            level = MaxLevel(new[] { new Reason("Orange", "") }, level);
                            if (dir == "Inbound") why.Add(new Reason("Orange", "Someone is connected INTO this PC via " + port.Name));
                            else if (dir == "Listening") why.Add(new Reason("Orange", "This PC accepts incoming " + port.Name + " connections"));
                            else why.Add(new Reason("Orange", "This PC is connected out to a " + port.Name + " service"));
                            break;
                        case "Web":
                            if (dir != "Outbound")
                            {
                                level = MaxLevel(new[] { new Reason("Orange", "") }, level);
                                why.Add(new Reason("Orange", "This PC accepts HTTPS connections on port " + svcPort + " - unusual for a home PC"));
                            }
                            break;
                    }
                }
                else if (state == "Listen")
                    why.Add(new Reason(plevel, "Untrusted program is listening for incoming connections on port " + lp));
                else if (hit == null)
                    why.Add(new Reason(plevel, "Untrusted program is talking to the " + scope + " on port " + rp));

                string threat = null;
                if (hit != null)
                {
                    threat = hit.Describe();
                    level = MaxLevel(new[] { new Reason(hit.Level, "") }, level);
                    why.Insert(0, new Reason(hit.Level, threat));
                    if (!string.IsNullOrEmpty(hit.Ref)) why.Insert(1, new Reason("Info", "Threat report: " + hit.Ref, true));
                    if (port == null || port.Kind == "Web" || port.Kind == "Weak")
                    {
                        kind = "C2";
                        svcName = (string.IsNullOrEmpty(hit.Family) ? "malware" : hit.Family) + " C2" + (port != null ? " over " + port.Name : "");
                    }
                }

                if (pi != null && !string.IsNullOrEmpty(pi.Reasons))
                    foreach (var line in pi.Reasons.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
                        why.Add(new Reason("Info", line, true));

                var connLines = why.Select(r => r.Raw ? r.T : "[" + Tag[r.S] + "] " + r.T);
                var top = why.FirstOrDefault(r => !r.Raw && r.S == level);
                string summary = null;
                if (top != null && level != "Green") summary = top.T;
                else if (pi != null) summary = pi.Summary;

                string remote, hostText;
                if (state == "Listen")
                {
                    remote = "";
                    hostText = scope == "Loopback" ? "this PC only" : "open to the network";
                }
                else
                {
                    remote = (ra.Contains(":") ? "[" + ra + "]" : ra) + ":" + rp;
                    if (!_dns.TryGetValue(ra, out hostText)) hostText = scope;
                }

                var item = new Item
                {
                    Key = ck, Count = 1, Category = "Connection", Level = level, Pid = pid,
                    Process = pi?.Process ?? "PID " + pid, Path = pi?.Path, Signer = pi?.Signer, Parent = pi?.Parent,
                    CommandLine = pi?.CommandLine, Desktop = pi?.Desktop,
                    Direction = dir, Local = (la.Contains(":") ? "[" + la + "]" : la) + ":" + lp, Remote = remote, RemoteHost = hostText,
                    Port = svcPort, Service = svcName, Kind = kind, State = state,
                    Summary = summary, Reasons = string.Join("\r\n", connLines),
                    Threat = threat, ThreatLevel = hit?.Level
                };
                byKey[ck] = item;
                items.Add(item);
            }
            return items;
        }

        // ------------------------------------------------------------------ main scan
        /// <summary>Orange headline that says where the unknown items are (programs / connections, or startup entries).</summary>
        public static string OrangeHeadline(int programs, int startup)
        {
            if (programs == 0 && startup > 0)
                return "ATTENTION - " + startup + (startup == 1 ? " startup entry is" : " startup entries are") + " unknown (see the Startup tab)";
            if (startup > 0) return "ATTENTION - some programs and startup entries are unknown";
            return "ATTENTION - some programs are unknown";
        }

        /// <summary>"N unknown" for the status line, split up when startup entries are among them.</summary>
        public static string UnknownText(int programs, int startup) =>
            (programs + startup) + " unknown" + (startup > 0 ? " (" + programs + " programs / connections, " + startup + " startup)" : "");

        /// <summary>Writes a user action (e.g. Block network) to the log file.</summary>
        public void LogAction(string message) =>
            Log(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " [ACTION    ] " + message);

        private EventItem NewEvent(string level, string message)
        {
            var e = new EventItem { Time = DateTime.Now, Level = level, Message = message };
            Log(e.Time.ToString("yyyy-MM-dd HH:mm:ss") + " [" + e.LevelText.PadRight(10) + "] " + message);
            try { AlertHistory.Append(LogDir, e); } catch (Exception) { }   // the timeline survives restarts
            if (WriteEventLog) EventLogOutput.Write(e);
            return e;
        }

        /// <summary>Also copy each alert to the Windows Event Log (Settings; off by default).</summary>
        public bool WriteEventLog { get => _writeEventLog; set => _writeEventLog = value; }
        private volatile bool _writeEventLog;

        public Snapshot Scan()
        {
            var sw = Stopwatch.StartNew();
            _tick++;
            var snap = new Snapshot { Time = DateTime.Now, IsAdmin = IsAdmin, First = _tick == 1 };
            if (snap.First)
                snap.Events.Add(NewEvent("Gray", "Monitoring started. Administrator: " + (IsAdmin ? "yes." : "no - some programs cannot be verified.")));

            ReadUserTrust();
            ReloadIntelIfChanged();

            // 1. processes
            var raw = Native.GetProcesses();
            var byPid = new Dictionary<int, Native.RawProcess>();
            foreach (var p in raw) byPid[p.Pid] = p;

            // first scan: check all program files in parallel (signatures + desktop-API scan)
            var newPaths = raw.Where(p => !string.IsNullOrEmpty(p.Path) && !_sig.ContainsKey(p.Path)).Select(p => p.Path)
                              .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            bool fileIntel = _intel.FileCount > 0;
            if (newPaths.Count > 4)
                Parallel.ForEach(newPaths, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount) },
                    path => { Signature(path); FileScan(path); if (fileIntel) IntelHash(path); });

            // 2. desktops
            var owners = new Dictionary<int, string>();
            var desktops = GetDesktops(byPid, owners);

            // 3. static per-process checks
            var stat = new Dictionary<int, ProcStatic>();
            var newStatic = new Dictionary<string, ProcStatic>();
            foreach (var p in raw)
            {
                var s = GetStatic(p, byPid);
                stat[s.Pid] = s;
                newStatic[s.Key] = s;
            }
            var staticBefore = _static;
            _static = newStatic;

            // 4. DLL injection check for browsers / explorer every 10 scans
            if (_tick % 10 == 1) UpdateModules(stat.Values.Where(s => s.IsBrowser || s.IsExplorer).ToList());

            // 5. checks that compare processes with each other
            var dyn = new Dictionary<int, List<Reason>>();
            void AddDyn(int pid, string sev, string text)
            {
                if (!dyn.TryGetValue(pid, out var l)) dyn[pid] = l = new List<Reason>();
                l.Add(new Reason(sev, text));
            }
            var plainExplorers = stat.Values.Where(s => s.IsExplorer && !string.IsNullOrEmpty(s.Cmd) && !RxExplorerHelper.IsMatch(s.Cmd))
                                            .OrderBy(s => s.Created).ToList();
            foreach (var s in plainExplorers.Skip(1))
                AddDyn(s.Pid, "Orange", "Extra explorer.exe instance - HVNC starts its own Explorer on the hidden desktop");

            var newDup = new Dictionary<string, int>();
            foreach (var g in stat.Values.Where(s => s.IsBrowser && s.IsMain).GroupBy(s => s.BaseName + "|" + s.UserData.ToLowerInvariant()))
            {
                var list = g.OrderBy(s => s.Created).ToList();
                if (list.Count < 2) continue;
                foreach (var s in list.Skip(1))
                {
                    _dupSeen.TryGetValue(s.Key, out int seen);
                    int n = seen + 1;
                    newDup[s.Key] = n;
                    if (n >= 2)
                        AddDyn(s.Pid, "Red", "Second copy of " + s.Name + " running on the SAME browser profile (" + s.UserData +
                            ") - HVNC uses this to reuse your logged-in sessions");
                }
            }
            _dupSeen = newDup;

            // 6. process items
            var procIndex = new Dictionary<int, Item>();
            foreach (var s in stat.Values)
            {
                var reasons = new List<Reason>(s.Reasons);
                string deskName = null;
                if (owners.TryGetValue(s.Pid, out deskName))
                    reasons.Add(new Reason("Red", "Has windows on the HIDDEN desktop '" + deskName + "' - this is exactly how HVNC works"));
                if (dyn.TryGetValue(s.Pid, out var dl)) reasons.AddRange(dl);
                if (_modules.TryGetValue(s.Key, out var mods))
                    foreach (var m in mods)
                    {
                        reasons.Add(new Reason("Red", "Unsigned DLL from a user folder is loaded inside " + s.Name + ": " + m + " (possible injection)"));
                        var dllHit = fileIntel ? _intel.MatchFile(IntelHash(m)) : null;
                        if (dllHit != null) reasons.AddRange(FileHitReasons(dllHit, "Loaded DLL " + System.IO.Path.GetFileName(m) + ": "));
                    }
                if (_hiddenImages.TryGetValue(s.Key, out var hiddenImgs))
                {
                    bool otherRed = reasons.Any(r => r.S == "Red");
                    foreach (var mem in HiddenImageReasons(s.Name, hiddenImgs, otherRed))
                        reasons.Add(new Reason(mem.Item1, mem.Item2));
                }
                // steady upload (screen streaming), only for programs that are not validly signed / trusted
                if (s.Base == "Orange" && _upload != null)
                {
                    var up = SteadyUploadReason(_upload.GetSteady(s.Pid), reasons.Any(r => r.S == "Red"));
                    if (up != null) reasons.Add(new Reason(up.Item1, up.Item2));
                }
                if (_memoryIncomplete.Contains(s.Key))
                    reasons.Add(new Reason("Orange", "The memory of " + s.Name + " could not be checked completely for injected code (" +
                                                     Native.TooFragmented + ") - unusual; malware can do this to hide"));

                // the program file itself is on the known-malware list (MalwareBazaar fingerprint)
                ThreatIntel.Hit fileHit = fileIntel ? _intel.MatchFile(IntelHash(s.Path)) : null;
                if (fileHit != null) reasons.AddRange(FileHitReasons(fileHit));

                string level = MaxLevel(reasons, s.Base);
                Format(reasons, level, s.Signer, out string summary, out string text);
                var item = new Item
                {
                    Key = "P|" + s.Key, Category = "Process", Level = level, Pid = s.Pid, Process = s.Name,
                    Path = s.Path, Signer = s.Signer, Parent = s.ParentText, CommandLine = s.Cmd, Desktop = deskName,
                    Summary = summary, Reasons = text,
                    Threat = fileHit?.Describe(), ThreatLevel = fileHit?.Level
                };
                snap.Processes.Add(item);
                procIndex[s.Pid] = item;
            }

            // 6b. loaded drivers against LOLDrivers (every ~20 scans, and right after the threat data changed)
            if (_tick % 20 == 1 || !ReferenceEquals(_driverIntel, _intel)) UpdateDrivers();
            snap.Processes.AddRange(_driverItems);
            // 6c. programs that start automatically (Run keys, Startup folders, scheduled tasks, services)
            snap.Startup.AddRange(GetStartupItems());
            snap.KnownBadFiles = snap.Processes.Count(p => p.Threat != null) + snap.Startup.Count(p => p.Threat != null);

            // 7. connections
            snap.Connections.AddRange(GetConnections(procIndex));
            snap.Desktops.AddRange(desktops);

            // a program talking to a known attacker server is itself suspicious
            foreach (var c in snap.Connections.Where(c => c.Threat != null))
            {
                if (!procIndex.TryGetValue(c.Pid, out var p)) continue;
                string line = "[" + Tag[c.ThreatLevel] + "] " + c.Threat + " (" + c.Remote + ")";
                if (p.Reasons != null && p.Reasons.Contains(line)) continue;
                p.Reasons = string.IsNullOrEmpty(p.Reasons) ? line : line + "\r\n" + p.Reasons;
                if (Sev[c.ThreatLevel] > Sev[p.Level]) { p.Level = c.ThreatLevel; p.Summary = c.Threat; }
            }
            snap.KnownC2 = snap.Connections.Count(c => c.Threat != null);
            snap.IntelStatus = _intel.StatusText(DateTime.UtcNow);

            // 8. counts and health
            foreach (var i in snap.Processes)
            {
                switch (i.Level) { case "Red": snap.ProcRed++; break; case "Orange": snap.ProcOrange++; break; case "Gray": snap.ProcGray++; break; default: snap.ProcGreen++; break; }
            }
            foreach (var i in snap.Connections)
            {
                switch (i.Level) { case "Red": snap.ConnRed++; break; case "Orange": snap.ConnOrange++; break; case "Gray": snap.ConnGray++; break; default: snap.ConnGreen++; break; }
                if (i.Kind == "Remote" || i.Kind == "Rat" || i.Kind == "Malware" || i.Kind == "C2")
                {
                    snap.RemoteAccess++;
                    if (i.Level == "Red") snap.RemoteRed++;
                }
                if (i.Port == 443)
                {
                    snap.Web443 += i.Count;
                    if (i.Level == "Green") snap.Web443Trusted += i.Count;
                    else if (i.Level == "Red") snap.Web443Red += i.Count;
                    else if (i.Level == "Orange") snap.Web443Orange += i.Count;
                }
            }
            snap.HiddenDesktops = snap.Desktops.Count(d => d.Level == "Red");
            snap.StartupRed = snap.Startup.Count(i => i.Level == "Red");
            snap.StartupOrange = snap.Startup.Count(i => i.Level == "Orange");

            int redTotal = snap.ProcRed + snap.ConnRed + snap.HiddenDesktops + snap.StartupRed;
            int orangeTotal = snap.ProcOrange + snap.ConnOrange + snap.StartupOrange;
            if (redTotal > 0) { snap.Health = "Red"; snap.Headline = "DANGER - suspicious activity found"; }
            else if (orangeTotal > 0) { snap.Health = "Orange"; snap.Headline = OrangeHeadline(snap.ProcOrange + snap.ConnOrange, snap.StartupOrange); }
            else { snap.Health = "Green"; snap.Headline = "OK - no signs of HVNC or unknown remote access"; }

            snap.Subline = string.Join("   |   ",
                snap.HiddenDesktops + " hidden desktop(s)",
                (snap.ProcRed + snap.ConnRed + snap.StartupRed) + " suspicious",
                UnknownText(snap.ProcOrange + snap.ConnOrange, snap.StartupOrange),
                snap.Web443 + " connections on 443 (" + snap.Web443Trusted + " trusted)",
                snap.RemoteAccess + " remote-access");
            if (snap.KnownBadFiles > 0)
                snap.Subline = snap.KnownBadFiles + " KNOWN MALWARE / BAD DRIVER file(s) on the threat list   |   " + snap.Subline;
            if (snap.KnownC2 > 0)
                snap.Subline = snap.KnownC2 + " connection(s) to KNOWN ATTACKER SERVERS   |   " + snap.Subline;
            if (snap.ProcGray > 0 && !IsAdmin)
                snap.Subline += "\n" + snap.ProcGray + " programs could not be checked - restart as Administrator for a full check.";

            // 8b. programs that came and went between scans (only when the process-start watcher runs)
            ReportShortLived(snap, staticBefore, newStatic);

            // 9. events for anything that newly became orange or red
            foreach (var it in snap.Desktops.Concat(snap.Processes).Concat(snap.Connections).Concat(snap.Startup))
            {
                if (it.Level != "Red" && it.Level != "Orange") continue;
                string ek = it.Category == "Connection" ? "C|" + it.Pid + "|" + it.Port + "|" + it.Direction : it.Key;
                if (!_prevLevels.TryGetValue(ek, out var prev) || Sev[it.Level] > Sev[prev])
                {
                    _prevLevels[ek] = it.Level;
                    string msg;
                    switch (it.Category)
                    {
                        case "Desktop": msg = "Hidden desktop '" + it.Process + "': " + it.Summary; break;
                        case "Driver": msg = "Driver " + it.Process + " (" + it.Path + "): " + it.Summary; break;
                        case "Startup": msg = "Starts automatically - " + it.Location + " '" + it.Process + "': " + it.Summary; break;
                        case "Connection": msg = it.Process + " (PID " + it.Pid + ") " + it.Direction.ToLowerInvariant() + " " + it.ServiceText + " " + it.Remote + ": " + it.Summary; break;
                        default: msg = it.Process + " (PID " + it.Pid + "): " + it.Summary; break;
                    }
                    snap.Events.Add(NewEvent(it.Level, msg));
                }
            }
            var hiddenNow = new HashSet<string>(snap.Desktops.Where(d => d.Level == "Red").Select(d => d.Process));
            foreach (var name in _prevHidden)
            {
                if (!hiddenNow.Contains(name))
                {
                    snap.Events.Add(NewEvent("Green", "Hidden desktop '" + name + "' was closed"));
                    _prevLevels.Remove("D|" + name);
                }
            }
            _prevHidden = hiddenNow;

            sw.Stop();
            snap.ScanMs = sw.Elapsed.TotalMilliseconds;
            return snap;
        }
    }

    /// <summary>Tiny reader / writer for trusted.json ({ "path": "sha256", ... }); compatible with the PowerShell version.</summary>
    internal static class TrustJson
    {
        private static readonly Regex Pair = new Regex(@"""((?:\\.|[^""\\])*)""\s*:\s*""((?:\\.|[^""\\])*)""");

        public static List<KeyValuePair<string, string>> Read(string file)
        {
            var list = new List<KeyValuePair<string, string>>();
            string text = File.ReadAllText(file, Encoding.UTF8);
            foreach (Match m in Pair.Matches(text))
                list.Add(new KeyValuePair<string, string>(Unescape(m.Groups[1].Value), Unescape(m.Groups[2].Value)));
            return list;
        }

        public static void Write(string file, List<KeyValuePair<string, string>> map)
        {
            var sb = new StringBuilder("{\r\n");
            for (int i = 0; i < map.Count; i++)
            {
                sb.Append("    \"").Append(Escape(map[i].Key)).Append("\": \"").Append(Escape(map[i].Value)).Append('"');
                sb.Append(i < map.Count - 1 ? ",\r\n" : "\r\n");
            }
            sb.Append("}\r\n");
            // write a temp file and swap it in, so the scanner never reads a half-written list
            string tmp = file + ".tmp";
            File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
            if (File.Exists(file)) File.Replace(tmp, file, null);
            else File.Move(tmp, file);
        }

        private static string Escape(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s)
            {
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                else sb.Append(c);
            }
            return sb.ToString();
        }

        private static string Unescape(string s)
        {
            if (s.IndexOf('\\') < 0) return s;
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c != '\\' || i + 1 >= s.Length) { sb.Append(c); continue; }
                char n = s[++i];
                switch (n)
                {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        if (i + 4 < s.Length) { sb.Append((char)Convert.ToInt32(s.Substring(i + 1, 4), 16)); i += 4; }
                        break;
                    default: sb.Append(n); break;   // \\  \"  \/
                }
            }
            return sb.ToString();
        }
    }
}
