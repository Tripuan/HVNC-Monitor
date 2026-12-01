using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows;

namespace AntiHvnc
{
    public sealed class Options
    {
        public int Interval = 3;
        public bool NoElevate;
        public string Screenshot;
        public int ScreenshotSeconds = 10;
        public int ScreenshotTab;
        public int ScreenshotTile;   // 1-6: click that tile before the screenshot (self-test)
        public string ReportFile;
        public bool UpdateIntel;
        /// <summary>Start hidden in the tray (used by the Start with Windows task).</summary>
        public bool Background;
        public string IntelUrl = ThreatIntel.DefaultUrl;

        public static Options Parse(string[] args)
        {
            var o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                string Next() => i + 1 < args.Length ? args[++i] : null;
                switch (a)
                {
                    case "--interval": if (int.TryParse(Next(), out int n)) o.Interval = Math.Max(1, Math.Min(60, n)); break;
                    case "--no-elevate": o.NoElevate = true; break;
                    case "--screenshot": o.Screenshot = Next(); break;
                    case "--screenshot-seconds": if (int.TryParse(Next(), out int s)) o.ScreenshotSeconds = s; break;
                    case "--screenshot-tab": if (int.TryParse(Next(), out int t)) o.ScreenshotTab = t; break;
                    case "--screenshot-tile": if (int.TryParse(Next(), out int k)) o.ScreenshotTile = k; break;
                    case "--report": o.ReportFile = Next(); break;
                    case "--update-intel": o.UpdateIntel = true; break;
                    case "--background": o.Background = true; break;
                    case "--intel-url":
                        var u = Next();
                        if (u != null && u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) o.IntelUrl = u;
                        break;
                }
            }
            return o;
        }

        public string ToArgs()
        {
            var sb = new StringBuilder("--no-elevate --interval " + Interval);
            return sb.ToString();
        }
    }

    public static class Program
    {
        /// <summary>Folder that holds logs\ and trusted.json: the folder of AntiHVNC.exe.</summary>
        public static string BaseDir => AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');

        [STAThread]
        public static int Main(string[] args)
        {
            var opt = Options.Parse(args);
            var engine = new Engine(BaseDir);

            // Headless: download the latest threat data (known attacker servers), then exit - or, combined with
            // --report, continue with the scan. Result goes to logs\intel-update.log. Exit code 3 = failed.
            if (opt.UpdateIntel)
            {
                var r = ThreatIntel.DownloadAsync(BaseDir, opt.IntelUrl).GetAwaiter().GetResult();
                try
                {
                    Directory.CreateDirectory(engine.LogDir);
                    File.AppendAllText(Path.Combine(engine.LogDir, "intel-update.log"),
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + r.Message + Environment.NewLine);
                }
                catch { }
                if (string.IsNullOrEmpty(opt.ReportFile)) return r.Ok ? 0 : 3;
            }

            // Headless: one scan, write a CSV report, exit. Example: AntiHVNC.exe --report C:\temp\report.csv
            if (!string.IsNullOrEmpty(opt.ReportFile))
            {
                try
                {
                    var snap = engine.Scan();
                    Report.WriteCsv(opt.ReportFile, snap);
                    File.WriteAllText(opt.ReportFile + ".summary.txt",
                        snap.Headline + Environment.NewLine + snap.Subline + Environment.NewLine +
                        "Scan took " + (snap.ScanMs / 1000).ToString("n1") + " s, administrator: " + (snap.IsAdmin ? "yes" : "no") + Environment.NewLine +
                        snap.IntelStatus + Environment.NewLine);
                    return snap.Health == "Red" ? 2 : snap.Health == "Orange" ? 1 : 0;
                }
                catch (Exception ex) { File.WriteAllText(opt.ReportFile + ".err.txt", ex.ToString()); return 3; }
            }

            bool selfTest = !string.IsNullOrEmpty(opt.Screenshot);

            // One monitor per user session: a second start brings the running one to the front instead.
            Mutex single = null;
            if (!selfTest)
            {
                single = new Mutex(false, SingleInstanceName);
                bool owned;
                // wait a little: "Restart as Administrator" starts the new copy just before the old one exits
                try { owned = single.WaitOne(TimeSpan.FromSeconds(opt.Background ? 2 : 3)); }
                catch (AbandonedMutexException) { owned = true; }
                if (!owned)
                {
                    single.Dispose();
                    if (!opt.Background && !SignalRunningInstance())
                        MessageBox.Show("HVNC Monitor is already running - look for its icon in the notification area (tray).",
                            "HVNC Monitor", MessageBoxButton.OK, MessageBoxImage.Information);
                    return 0;
                }
            }

            try
            {
                // Ask for Administrator (recommended). If the user answers No, keep running with normal rights.
                if (!engine.IsAdmin && !opt.NoElevate && !opt.Background && !selfTest)
                {
                    if (single != null) { single.ReleaseMutex(); single.Dispose(); single = null; }
                    if (RestartElevated(opt)) return 0;
                    single = new Mutex(false, SingleInstanceName);
                    try { single.WaitOne(TimeSpan.FromSeconds(2)); } catch (AbandonedMutexException) { }
                }

                // Closing the window may only hide it (tray), so the app ends when MainWindow says so.
                var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                app.DispatcherUnhandledException += (s, e) =>
                {
                    MessageBox.Show("Unexpected error:\n" + e.Exception.Message, "HVNC Monitor", MessageBoxButton.OK, MessageBoxImage.Error);
                    e.Handled = true;
                };
                var win = new MainWindow(engine, opt);
                if (single != null) WatchForShowRequests(win);
                if (!opt.Background) win.Show();
                return app.Run();
            }
            finally
            {
                if (single != null) { try { single.ReleaseMutex(); } catch (ApplicationException) { } single.Dispose(); }
            }
        }

        private const string SingleInstanceName = @"Local\HVNC-Monitor-UI";
        private const string ShowEventName = @"Local\HVNC-Monitor-Show";

        /// <summary>Asks the running copy to show its window. False if it could not be reached (e.g. it runs elevated).</summary>
        private static bool SignalRunningInstance()
        {
            try
            {
                using (var ev = EventWaitHandle.OpenExisting(ShowEventName)) return ev.Set();
            }
            catch (Exception) { return false; }
        }

        private static void WatchForShowRequests(MainWindow win)
        {
            EventWaitHandle ev;
            try { ev = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName); }
            catch (Exception) { return; }
            var t = new Thread(() =>
            {
                while (true)
                {
                    ev.WaitOne();
                    try { win.Dispatcher.BeginInvoke(new Action(win.ShowFromTray)); }
                    catch (Exception) { return; }   // dispatcher gone: the app is exiting
                }
            }) { IsBackground = true, Name = "HVNC show requests" };
            t.Start();
        }

        /// <summary>Start a new elevated copy. Returns false if the UAC prompt was declined.</summary>
        public static bool RestartElevated(Options opt)
        {
            try
            {
                var exe = Process.GetCurrentProcess().MainModule.FileName;
                Process.Start(new ProcessStartInfo(exe, opt.ToArgs()) { UseShellExecute = true, Verb = "runas" });
                return true;
            }
            catch (Win32Exception) { return false; }   // 1223 = the user clicked No
        }
    }
}
