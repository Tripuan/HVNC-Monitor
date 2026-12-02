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
        public int Interval = AppSettings.DefaultInterval;
        /// <summary>True when --interval was given: it then overrides the interval in Settings.</summary>
        public bool IntervalSet;
        public bool NoElevate;
        public string Screenshot;
        public int ScreenshotSeconds = 10;
        public int ScreenshotTab;
        public int ScreenshotTile;   // 1-6: click that tile before the screenshot (self-test)
        public bool ScreenshotSettings;   // self-test: capture the Settings window instead of the main window
        public bool ScreenshotGuide;      // self-test: capture the red-alert guide for the most important red finding
        /// <summary>Testing: run even if a monitor is already running in this session (skips the one-copy rule).</summary>
        public bool SeparateInstance;
        /// <summary>--report only: record process starts for this many seconds before the scan, so short-lived
        /// launchers are caught (used by the detection test).</summary>
        public int WatchSeconds;
        /// <summary>Turn on the screen-streaming check for this run (same as the Settings box; Administrator only).</summary>
        public bool WatchUploads;
        /// <summary>Testing only: the upload check also measures loopback connections (the simulator streams over loopback).</summary>
        public bool CountLoopbackUploads;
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
                    case "--interval":
                        if (int.TryParse(Next(), out int n)) { o.Interval = Math.Max(1, Math.Min(60, n)); o.IntervalSet = true; }
                        break;
                    case "--no-elevate": o.NoElevate = true; break;
                    case "--screenshot": o.Screenshot = Next(); break;
                    case "--screenshot-seconds": if (int.TryParse(Next(), out int s)) o.ScreenshotSeconds = s; break;
                    case "--screenshot-tab": if (int.TryParse(Next(), out int t)) o.ScreenshotTab = t; break;
                    case "--screenshot-tile": if (int.TryParse(Next(), out int k)) o.ScreenshotTile = k; break;
                    case "--report": o.ReportFile = Next(); break;
                    case "--update-intel": o.UpdateIntel = true; break;
                    case "--background": o.Background = true; break;
                    case "--screenshot-settings": o.ScreenshotSettings = true; break;
                    case "--screenshot-guide": o.ScreenshotGuide = true; break;
                    case "--separate-instance": o.SeparateInstance = true; break;
                    case "--watch-uploads": o.WatchUploads = true; break;
                    case "--count-loopback-uploads": o.CountLoopbackUploads = true; break;
                    case "--watch-seconds":
                        if (int.TryParse(Next(), out int w)) o.WatchSeconds = Math.Max(0, Math.Min(600, w));
                        break;
                    case "--intel-url":
                        var u = Next();
                        if (u != null && u.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) o.IntelUrl = u;
                        break;
                }
            }
            return o;
        }

        /// <summary>Arguments for the elevated restart: keeps an explicit --interval, otherwise Settings decides.</summary>
        public string ToArgs()
        {
            var sb = new StringBuilder("--no-elevate");
            if (IntervalSet) sb.Append(" --interval ").Append(Interval);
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
            var engine = new Engine(BaseDir) { CountLoopbackUploads = opt.CountLoopbackUploads, WatchUploads = opt.WatchUploads };

            // Headless: download the latest threat data (known attacker servers), then exit - or, combined with
            // --report, continue with the scan. Result goes to logs\intel-update.log. Exit code 3 = failed.
            if (opt.UpdateIntel)
            {
                var r = ThreatIntel.DownloadAsync(BaseDir, opt.IntelUrl).GetAwaiter().GetResult();
                ThreatIntel.LogUpdate(engine.LogDir, r.Message);
                if (string.IsNullOrEmpty(opt.ReportFile)) return r.Ok ? 0 : 3;
            }

            // Headless: one scan, write a CSV report, exit. Example: AntiHVNC.exe --report C:\temp\report.csv
            if (!string.IsNullOrEmpty(opt.ReportFile))
            {
                try
                {
                    if (opt.WatchSeconds > 0)
                    {
                        // record process starts, then scan after N seconds - or earlier, as soon as <report>.scan-now
                        // appears (the detection test creates it once its scenarios are running)
                        string scanNow = opt.ReportFile + ".scan-now";
                        try { File.Delete(scanNow); } catch (Exception) { }   // a stale one would end the wait at once
                        engine.StartProcessWatch();
                        var until = DateTime.UtcNow.AddSeconds(opt.WatchSeconds);
                        while (DateTime.UtcNow < until && !File.Exists(scanNow)) Thread.Sleep(250);
                        try { File.Delete(scanNow); } catch (Exception) { }
                    }
                    var snap = engine.Scan();
                    Report.WriteCsv(opt.ReportFile, snap);
                    File.WriteAllText(opt.ReportFile + ".summary.txt",
                        snap.Headline + Environment.NewLine + snap.Subline + Environment.NewLine +
                        "Scan took " + (snap.ScanMs / 1000).ToString("n1") + " s, administrator: " + (snap.IsAdmin ? "yes" : "no") + Environment.NewLine +
                        snap.IntelStatus + Environment.NewLine);
                    return snap.Health == "Red" ? 2 : snap.Health == "Orange" ? 1 : 0;
                }
                catch (Exception ex) { File.WriteAllText(opt.ReportFile + ".err.txt", ex.ToString()); return 3; }
                finally { engine.StopProcessWatch(); }
            }

            bool selfTest = !string.IsNullOrEmpty(opt.Screenshot);

            // One monitor per user session: a second start brings the running one to the front instead.
            SingleInstance single = null;
            if (!selfTest && !opt.SeparateInstance)
            {
                single = new SingleInstance();
                // wait a little: "Restart as Administrator" starts the new copy just before the old one exits
                if (!single.TryAcquire(TimeSpan.FromSeconds(opt.Background ? 2 : 3)))
                {
                    single.Dispose();
                    return AlreadyRunning(opt);
                }
            }

            try
            {
                // Ask for Administrator (recommended). If the user answers No, keep running with normal rights.
                if (!engine.IsAdmin && !opt.NoElevate && !opt.Background && !selfTest)
                {
                    single?.Release();
                    if (RestartElevated(opt)) return 0;
                    // UAC declined: another copy may have started in the meantime
                    if (single != null && !single.TryAcquire(TimeSpan.FromSeconds(2))) return AlreadyRunning(opt);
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
                single?.Dispose();
            }
        }

        /// <summary>Another copy runs: ask it to show its window (or say where it is) and exit.</summary>
        private static int AlreadyRunning(Options opt)
        {
            if (!opt.Background && !SingleInstance.SignalRunningCopy())
                MessageBox.Show("HVNC Monitor is already running - look for its icon in the notification area (tray).",
                    "HVNC Monitor", MessageBoxButton.OK, MessageBoxImage.Information);
            return 0;
        }

        private static void WatchForShowRequests(MainWindow win)
        {
            var ev = SingleInstance.CreateShowEvent();
            if (ev == null) return;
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
