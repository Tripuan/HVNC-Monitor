using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;

namespace AntiHvnc
{
    /// <summary>
    /// "Start with Windows": a Task Scheduler task that starts AntiHVNC.exe --background at logon, as Administrator
    /// (a Run registry key cannot start a program elevated without a UAC prompt).
    ///
    /// Created and removed only when the user changes the setting. Defined with XML so that it never stops after
    /// the default 3-day execution limit and also runs on battery.
    /// </summary>
    internal static class StartupTask
    {
        public const string TaskName = "HVNC Monitor";
        public const string BackgroundArg = "--background";
        private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

        public static string CurrentUser()
        {
            using (var id = WindowsIdentity.GetCurrent()) return id.Name;
        }

        /// <summary>Task definition for Task Scheduler (schtasks /Create /XML).</summary>
        public static string BuildXml(string exePath, string userId, bool runElevated = true)
        {
            var doc = new XDocument(
                new XElement(Ns + "Task", new XAttribute("version", "1.2"),
                    new XElement(Ns + "RegistrationInfo",
                        new XElement(Ns + "Description", "Starts HVNC Monitor in the tray when you sign in. Created from its Settings (Start with Windows); turn it off there to remove this task.")),
                    new XElement(Ns + "Triggers",
                        new XElement(Ns + "LogonTrigger",
                            new XElement(Ns + "Enabled", "true"),
                            new XElement(Ns + "UserId", userId),
                            new XElement(Ns + "Delay", "PT10S"))),
                    new XElement(Ns + "Principals",
                        new XElement(Ns + "Principal", new XAttribute("id", "Author"),
                            new XElement(Ns + "UserId", userId),
                            new XElement(Ns + "LogonType", "InteractiveToken"),
                            new XElement(Ns + "RunLevel", runElevated ? "HighestAvailable" : "LeastPrivilege"))),
                    new XElement(Ns + "Settings",
                        new XElement(Ns + "MultipleInstancesPolicy", "IgnoreNew"),
                        new XElement(Ns + "DisallowStartIfOnBatteries", "false"),
                        new XElement(Ns + "StopIfGoingOnBatteries", "false"),
                        new XElement(Ns + "AllowHardTerminate", "true"),
                        new XElement(Ns + "StartWhenAvailable", "false"),
                        new XElement(Ns + "RunOnlyIfNetworkAvailable", "false"),
                        new XElement(Ns + "IdleSettings",
                            new XElement(Ns + "StopOnIdleEnd", "false"),
                            new XElement(Ns + "RestartOnIdle", "false")),
                        new XElement(Ns + "AllowStartOnDemand", "true"),
                        new XElement(Ns + "Enabled", "true"),
                        new XElement(Ns + "Hidden", "false"),
                        new XElement(Ns + "RunOnlyIfIdle", "false"),
                        new XElement(Ns + "ExecutionTimeLimit", "PT0S"),   // never stop it
                        new XElement(Ns + "Priority", "7")),
                    new XElement(Ns + "Actions", new XAttribute("Context", "Author"),
                        new XElement(Ns + "Exec",
                            new XElement(Ns + "Command", exePath),
                            new XElement(Ns + "Arguments", BackgroundArg),
                            new XElement(Ns + "WorkingDirectory", Path.GetDirectoryName(exePath) ?? "")))));
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" + doc.Root;
        }

        /// <summary>The program path inside a task definition, or null.</summary>
        public static string ParseCommand(string taskXml)
        {
            if (string.IsNullOrWhiteSpace(taskXml)) return null;
            try
            {
                var doc = XDocument.Parse(taskXml.Trim());
                return doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value?.Trim().Trim('"');
            }
            catch (Exception) { return null; }
        }

        /// <summary>Program path of the existing task, or null when there is none.</summary>
        public static string RegisteredCommand(string taskName = TaskName)
        {
            var r = Schtasks("/Query /TN \"" + taskName + "\" /XML");
            return r.ExitCode == 0 ? ParseCommand(r.Output) : null;
        }

        /// <summary>Creates or replaces the task. Needs Administrator when <paramref name="runElevated"/> is true.</summary>
        public static void Register(string exePath, string taskName = TaskName, bool runElevated = true)
        {
            string xmlFile = Path.Combine(Path.GetTempPath(), "hvnc-monitor-task-" + Guid.NewGuid().ToString("N") + ".xml");
            try
            {
                File.WriteAllText(xmlFile, BuildXml(exePath, CurrentUser(), runElevated), Encoding.Unicode);
                var r = Schtasks("/Create /TN \"" + taskName + "\" /XML \"" + xmlFile + "\" /F");
                if (r.ExitCode != 0) throw new InvalidOperationException("Task Scheduler refused the task: " + r.Output.Trim());
            }
            finally { try { File.Delete(xmlFile); } catch (Exception) { } }
        }

        /// <summary>Removes the task; nothing happens if it does not exist.</summary>
        public static void Unregister(string taskName = TaskName)
        {
            if (RegisteredCommand(taskName) == null) return;
            var r = Schtasks("/Delete /TN \"" + taskName + "\" /F");
            if (r.ExitCode != 0) throw new InvalidOperationException("Task Scheduler could not remove the task: " + r.Output.Trim());
        }

        private struct RunResult { public int ExitCode; public string Output; }

        private static RunResult Schtasks(string args)
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), args)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardOutputEncoding = Encoding.Default, StandardErrorEncoding = Encoding.Default
            };
            using (var p = Process.Start(psi))
            {
                // read both streams fully before waiting, so a large /XML output cannot block the child
                var err = p.StandardError.ReadToEndAsync();
                string output = p.StandardOutput.ReadToEnd();
                if (!p.WaitForExit(30000)) { try { p.Kill(); } catch (Exception) { } return new RunResult { ExitCode = -1, Output = "schtasks.exe did not finish" }; }
                return new RunResult { ExitCode = p.ExitCode, Output = output + err.Result };
            }
        }
    }
}
