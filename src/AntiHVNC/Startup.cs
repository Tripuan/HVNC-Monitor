using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AntiHvnc
{
    /// <summary>One place from which Windows starts a program automatically.</summary>
    public sealed class StartupEntry
    {
        /// <summary>Where it is registered, in words (e.g. "Run key (this user)").</summary>
        public string Location;
        /// <summary>Value name, shortcut name, task path or service name.</summary>
        public string Name;
        /// <summary>The command it runs.</summary>
        public string Command;
    }

    /// <summary>What a startup command actually runs.</summary>
    public sealed class StartupTarget
    {
        /// <summary>The file that runs: the program, or the script / DLL a host such as rundll32 is given.</summary>
        public string Path;
        /// <summary>The host program when the entry starts a script or DLL through it (rundll32.exe, powershell.exe, ...).</summary>
        public string Host;
        /// <summary>A script host is given a command line instead of a file (e.g. powershell -EncodedCommand).</summary>
        public bool Inline;
    }

    /// <summary>
    /// Reads the places from which programs start automatically: Run / RunOnce registry keys (this user and all
    /// users), the Startup folders, scheduled tasks and automatic services. Read-only: nothing is changed.
    /// </summary>
    public static class StartupScan
    {
        private static readonly string[] RunKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce"
        };

        /// <summary>Programs that run a script or DLL given on their command line.</summary>
        private static readonly HashSet<string> Hosts = new HashSet<string>(
            new[] { "rundll32", "regsvr32", "mshta", "wscript", "cscript", "powershell", "pwsh", "cmd" }, StringComparer.OrdinalIgnoreCase);
        /// <summary>Hosts that can also run code written directly on the command line.</summary>
        private static readonly HashSet<string> ScriptHosts = new HashSet<string>(
            new[] { "mshta", "wscript", "cscript", "powershell", "pwsh" }, StringComparer.OrdinalIgnoreCase);

        /// <summary>cmd.exe given a command to run (/c, /k) rather than a batch file.</summary>
        private static readonly Regex RxCmdInline = new Regex(@"(^|\s)/[ck]\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Regex RxPayload = new Regex(
            @"(?:""([^""]+?\.(?:dll|exe|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|cpl|ocx))""|([^\s"",]+?\.(?:dll|exe|ps1|vbs|vbe|js|jse|hta|bat|cmd|wsf|cpl|ocx))(?=[\s,]|$))",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Longest wait for the scheduled-task list (and for the services query).</summary>
        internal static readonly TimeSpan TaskReadLimit = TimeSpan.FromSeconds(20);

        public static List<StartupEntry> Collect()
        {
            var list = new List<StartupEntry>();
            try { ReadRunKeys(list); } catch (Exception) { }
            try { ReadStartupFolders(list); } catch (Exception) { }
            // Task Scheduler can be slow on PCs with very many tasks: don't let it hold up the scan (the first scan and
            // --report wait for this). After the time limit the tasks are left out of this round; the next refresh tries again.
            var tasks = new List<StartupEntry>();
            var read = System.Threading.Tasks.Task.Run(() => { try { ReadScheduledTasks(tasks); } catch (Exception) { } });
            if (read.Wait(TaskReadLimit)) list.AddRange(tasks);
            try { ReadServices(list); } catch (Exception) { }
            return list.GroupBy(e => e.Location + "|" + e.Name + "|" + e.Command, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
        }

        private static void ReadRunKeys(List<StartupEntry> list)
        {
            foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
                foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
                {
                    if (hive == RegistryHive.CurrentUser && view == RegistryView.Registry32) continue;   // HKCU is not split
                    using (var root = RegistryKey.OpenBaseKey(hive, view))
                        foreach (var path in RunKeys)
                            using (var key = root.OpenSubKey(path))
                            {
                                if (key == null) continue;
                                string where = (path.EndsWith("RunOnce") ? "RunOnce key" : "Run key") +
                                               (hive == RegistryHive.CurrentUser ? " (this user)" : " (all users" + (view == RegistryView.Registry32 ? ", 32-bit" : "") + ")");
                                foreach (var n in key.GetValueNames())
                                {
                                    var v = key.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                                    if (!string.IsNullOrWhiteSpace(v))
                                        list.Add(new StartupEntry { Location = where, Name = n.Length == 0 ? "(default)" : n, Command = v });
                                }
                            }
                }
        }

        private static void ReadStartupFolders(List<StartupEntry> list)
        {
            var folders = new[]
            {
                Tuple.Create(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Startup folder (this user)"),
                Tuple.Create(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Startup folder (all users)")
            };
            foreach (var f in folders)
            {
                if (string.IsNullOrEmpty(f.Item1) || !Directory.Exists(f.Item1)) continue;
                foreach (var file in Directory.GetFiles(f.Item1))
                {
                    if (string.Equals(Path.GetFileName(file), "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string cmd = string.Equals(Path.GetExtension(file), ".lnk", StringComparison.OrdinalIgnoreCase)
                        ? ResolveShortcut(file) ?? Quote(file)
                        : Quote(file);
                    list.Add(new StartupEntry { Location = f.Item2, Name = Path.GetFileName(file), Command = cmd });
                }
            }
        }

        private static string Quote(string p) => "\"" + p + "\"";

        /// <summary>Target and arguments of a .lnk file (Windows Script Host's shortcut reader; read-only).</summary>
        private static string ResolveShortcut(string lnk)
        {
            object shell = null, sc = null;
            try
            {
                var t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return null;
                shell = Activator.CreateInstance(t);
                dynamic s = shell;
                sc = s.CreateShortcut(lnk);
                dynamic d = sc;
                string target = d.TargetPath, args = d.Arguments;
                if (string.IsNullOrEmpty(target)) return null;
                // Windows Installer "advertised" shortcut: TargetPath is only the icon file under %windir%\Installer
                if (IsInstallerIcon(target)) target = AdvertisedTarget(lnk) ?? target;
                return Quote(target) + (string.IsNullOrEmpty(args) ? "" : " " + args);
            }
            catch (Exception) { return null; }
            finally
            {
                if (sc != null && Marshal.IsComObject(sc)) Marshal.ReleaseComObject(sc);
                if (shell != null && Marshal.IsComObject(shell)) Marshal.ReleaseComObject(shell);
            }
        }

        internal static bool IsInstallerIcon(string target)
        {
            string win = Environment.GetEnvironmentVariable("windir");
            return !string.IsNullOrEmpty(win) && target != null &&
                   target.StartsWith(Path.Combine(win, "Installer") + "\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The real program of a Windows Installer advertised shortcut (Windows Installer's own API, read-only).</summary>
        private static string AdvertisedTarget(string lnk)
        {
            object inst = null, rec = null;
            try
            {
                var t = Type.GetTypeFromProgID("WindowsInstaller.Installer");
                if (t == null) return null;
                inst = Activator.CreateInstance(t);
                rec = t.InvokeMember("ShortcutTarget", System.Reflection.BindingFlags.GetProperty, null, inst, new object[] { lnk });
                var rt = rec.GetType();
                string product = rt.InvokeMember("StringData", System.Reflection.BindingFlags.GetProperty, null, rec, new object[] { 1 }) as string;
                string component = rt.InvokeMember("StringData", System.Reflection.BindingFlags.GetProperty, null, rec, new object[] { 3 }) as string;
                if (string.IsNullOrEmpty(product) || string.IsNullOrEmpty(component)) return null;
                string path = t.InvokeMember("ComponentPath", System.Reflection.BindingFlags.GetProperty, null, inst, new object[] { product, component }) as string;
                return string.IsNullOrEmpty(path) ? null : path;
            }
            catch (Exception) { return null; }
            finally
            {
                if (rec != null && Marshal.IsComObject(rec)) Marshal.ReleaseComObject(rec);
                if (inst != null && Marshal.IsComObject(inst)) Marshal.ReleaseComObject(inst);
            }
        }

        /// <summary>Enabled scheduled tasks that run a program (Task Scheduler's own API, read-only).</summary>
        private static void ReadScheduledTasks(List<StartupEntry> list)
        {
            var t = Type.GetTypeFromProgID("Schedule.Service");
            if (t == null) return;
            dynamic svc = Activator.CreateInstance(t);
            try
            {
                svc.Connect();
                WalkTasks(svc.GetFolder("\\"), list, 0);
            }
            finally { Marshal.ReleaseComObject(svc); }
        }

        private static void WalkTasks(dynamic folder, List<StartupEntry> list, int depth)
        {
            if (depth > 12) return;
            try
            {
                dynamic tasks = folder.GetTasks(1);   // 1 = include hidden tasks
                int n = tasks.Count;
                for (int i = 1; i <= n; i++)
                {
                    try
                    {
                        dynamic task = tasks.Item(i);
                        if (!(bool)task.Enabled) continue;
                        string path = task.Path;
                        dynamic actions = task.Definition.Actions;
                        int an = actions.Count;
                        for (int a = 1; a <= an; a++)
                        {
                            dynamic act = actions.Item(a);
                            if ((int)act.Type != 0) continue;   // 0 = start a program
                            string exe = act.Path, args = act.Arguments;
                            if (string.IsNullOrWhiteSpace(exe)) continue;
                            exe = exe.Trim().Trim('"');
                            list.Add(new StartupEntry { Location = "Scheduled task", Name = path, Command = Quote(exe) + (string.IsNullOrEmpty(args) ? "" : " " + args) });
                        }
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception) { }
            try
            {
                dynamic subs = folder.GetFolders(0);
                int n = subs.Count;
                for (int i = 1; i <= n; i++)
                {
                    try { WalkTasks(subs.Item(i), list, depth + 1); } catch (Exception) { }
                }
            }
            catch (Exception) { }
        }

        private static void ReadServices(List<StartupEntry> list)
        {
            using (var q = new ManagementObjectSearcher("SELECT Name, PathName FROM Win32_Service WHERE StartMode = 'Auto'")
                   { Options = new EnumerationOptions { Timeout = TaskReadLimit, ReturnImmediately = true } })
            using (var res = q.Get())
                foreach (ManagementObject o in res)
                    using (o)
                    {
                        var p = o["PathName"] as string;
                        if (!string.IsNullOrWhiteSpace(p)) list.Add(new StartupEntry { Location = "Service (starts automatically)", Name = o["Name"] as string, Command = p });
                    }
        }

        // ------------------------------------------------------------------ what a command runs (pure; tested)

        /// <summary>
        /// The file a startup command runs. Handles quoted and unquoted paths with spaces, environment variables,
        /// bare names of System32 programs, and hosts such as rundll32 / powershell, for which the script or DLL
        /// they are given is the file that matters.
        /// </summary>
        public static StartupTarget ResolveTarget(string command, Func<string, bool> exists, string systemDir)
        {
            if (string.IsNullOrWhiteSpace(command)) return null;
            try { return Resolve(command, exists, systemDir); }
            catch (ArgumentException) { return null; }   // characters a file path cannot contain
        }

        private static StartupTarget Resolve(string command, Func<string, bool> exists, string systemDir)
        {
            string cmd = Environment.ExpandEnvironmentVariables(command.Trim());
            if (cmd.StartsWith(@"\??\")) cmd = cmd.Substring(4);
            SplitCommand(cmd, exists, out string exe, out string args);
            if (string.IsNullOrEmpty(exe)) return null;
            exe = Locate(exe, exists, systemDir);

            var t = new StartupTarget { Path = exe };
            string bn = Path.GetFileNameWithoutExtension(exe);
            if (Hosts.Contains(bn))
            {
                t.Host = Path.GetFileName(exe);
                string payload = FindPayload(args, exists, systemDir);
                if (payload != null) t.Path = payload;
                else if (ScriptHosts.Contains(bn) && !string.IsNullOrWhiteSpace(args)) t.Inline = true;
                else if (string.Equals(bn, "cmd", StringComparison.OrdinalIgnoreCase) && RxCmdInline.IsMatch(args ?? "")) t.Inline = true;
            }
            return t;
        }

        internal static void SplitCommand(string cmd, Func<string, bool> exists, out string exe, out string args)
        {
            exe = null; args = "";
            if (cmd.StartsWith("\""))
            {
                int end = cmd.IndexOf('"', 1);
                if (end < 0) { exe = cmd.Trim('"'); return; }
                exe = cmd.Substring(1, end - 1);
                args = cmd.Substring(end + 1).Trim();
                return;
            }
            // unquoted: the longest run of words that is an existing file ("C:\Program Files\App\app.exe -x")
            var words = cmd.Split(' ');
            for (int i = words.Length; i >= 1; i--)
            {
                string cand = string.Join(" ", words.Take(i));
                if (IsRooted(cand) && (exists(cand) || exists(cand + ".exe")))
                {
                    exe = exists(cand) ? cand : cand + ".exe";
                    args = string.Join(" ", words.Skip(i)).Trim();
                    return;
                }
            }
            // nothing found on disk: cut after the first word ending in .exe (the file may have been deleted)
            int exeWord = Array.FindIndex(words, w => w.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
            int take = exeWord >= 0 ? exeWord + 1 : 1;
            exe = string.Join(" ", words.Take(take));
            args = string.Join(" ", words.Skip(take)).Trim();
        }

        /// <summary>"C:\..." or "\\server\..." (Path.IsPathRooted throws on quotes and other characters in .NET Framework).</summary>
        internal static bool IsRooted(string p) =>
            p != null && (p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && p[2] == '\\' || p.StartsWith(@"\\"));

        private static string Locate(string file, Func<string, bool> exists, string systemDir)
        {
            if (IsRooted(file) || string.IsNullOrEmpty(systemDir)) return file;
            string withExe = Path.HasExtension(file) ? file : file + ".exe";
            string sys = Path.Combine(systemDir, withExe);
            return exists(sys) ? sys : withExe;
        }

        private static string FindPayload(string args, Func<string, bool> exists, string systemDir)
        {
            if (string.IsNullOrWhiteSpace(args)) return null;
            string first = null;
            foreach (Match m in RxPayload.Matches(args))
            {
                string p = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                p = Locate(p.Trim(), exists, systemDir);
                if (exists(p)) return p;
                if (first == null && IsRooted(p)) first = p;
            }
            return first;
        }
    }
}
