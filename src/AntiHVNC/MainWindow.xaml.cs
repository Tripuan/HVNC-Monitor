using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Media;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace AntiHvnc
{
    public partial class MainWindow : Window
    {
        private readonly Engine _engine;
        private readonly Options _opt;

        private readonly ObservableCollection<Item> _colNet = new ObservableCollection<Item>();
        private readonly ObservableCollection<Item> _colProc = new ObservableCollection<Item>();
        private readonly ObservableCollection<Item> _colDesk = new ObservableCollection<Item>();
        private readonly ObservableCollection<Item> _colStart = new ObservableCollection<Item>();
        private readonly ObservableCollection<EventItem> _colEvt = new ObservableCollection<EventItem>();
        private readonly List<ICollectionView> _views = new List<ICollectionView>();

        private string _filterText = "";
        private bool _onlyProblems;

        // Tile filters: clicking a tile shows only the rows it counts.
        private sealed class TileFilter
        {
            public string Label;
            public Func<Item, bool> Match;
            public Func<Snapshot, int> Tab;   // which tab to open
        }
        private const int TabNetIdx = 0, TabProcIdx = 1, TabDeskIdx = 2, TabStartIdx = 3, TabEventsIdx = 4;
        private Dictionary<Border, TileFilter> _tileFilters;
        private Border _activeTile;
        private string _selKey;
        private object _selected;
        private Snapshot _lastSnap;

        // scanner thread
        private Thread _scanner;
        private volatile bool _stop, _paused;
        private readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private volatile bool _scanNow;

        // background mode
        private readonly AppSettings _settings;
        private TrayIcon _tray;
        private bool _exiting, _trayHintShown;
        // seconds between scans: --interval if given, otherwise Settings (read by the scanner thread)
        private volatile int _intervalSeconds = AppSettings.DefaultInterval;

        private static readonly Dictionary<string, string> LevelHex = new Dictionary<string, string>
            { { "Red", "#F85149" }, { "Orange", "#E3A33B" }, { "Green", "#3FB950" }, { "Gray", "#8B949E" } };

        public MainWindow(Engine engine, Options opt)
        {
            _engine = engine;
            _opt = opt;
            InitializeComponent();

            GuidePorts.Text = BuildPortGuide();
            if (_engine.IsAdmin) BtnAdmin.Visibility = Visibility.Collapsed;

            _views.Add(SetView(_colNet, GridNet, true));
            _views.Add(SetView(_colProc, GridProc, true));
            _views.Add(SetView(_colDesk, GridDesk, true));
            _views.Add(SetView(_colStart, GridStartup, true));
            _views.Add(SetView(_colEvt, GridEvents, false));

            foreach (var g in new[] { GridNet, GridProc, GridDesk, GridStartup, GridEvents })
                g.SelectionChanged += (s, e) => { if (((DataGrid)s).SelectedItem != null) SetSelected(((DataGrid)s).SelectedItem); };

            _tileFilters = new Dictionary<Border, TileFilter>
            {
                [T1] = new TileFilter { Label = "Hidden desktops", Tab = s => TabDeskIdx,
                    Match = i => i.Category == "Desktop" && i.Level == "Red" },
                [T2] = new TileFilter { Label = "Suspicious",
                    Tab = s => s != null && s.ProcRed == 0 && s.ConnRed > 0 ? TabNetIdx
                             : s != null && s.ProcRed == 0 && s.StartupRed > 0 ? TabStartIdx : TabProcIdx,
                    Match = i => i.Level == "Red" },
                [T3] = new TileFilter { Label = "Unknown programs",
                    Tab = s => s != null && s.ProcOrange == 0 && s.StartupOrange > 0 ? TabStartIdx : TabProcIdx,
                    Match = i => (i.Category == "Process" || i.Category == "Startup") && i.Level == "Orange" },
                [T4] = new TileFilter { Label = "Port 443 connections", Tab = s => TabNetIdx,
                    Match = i => i.Category == "Connection" && i.Port == 443 },
                [T5] = new TileFilter { Label = "Remote-access ports", Tab = s => TabNetIdx,
                    Match = i => i.Category == "Connection" && (i.Kind == "Remote" || i.Kind == "Rat" || i.Kind == "Malware" || i.Kind == "C2") },
                [T6] = new TileFilter { Label = "Not verified", Tab = s => TabProcIdx,
                    Match = i => i.Category == "Process" && i.Level == "Gray" },
            };
            foreach (var tile in _tileFilters.Keys)
                tile.MouseLeftButtonUp += (s, e) => ToggleTile((Border)s);
            BtnClearFilter.Click += (s, e) => ToggleTile(null);

            SearchBox.TextChanged +=(s, e) => { _filterText = SearchBox.Text.Trim(); RefreshFilters(); };
            OnlyProblems.Click += (s, e) => { _onlyProblems = OnlyProblems.IsChecked == true; RefreshFilters(); };
            BtnScan.Click += (s, e) => { RequestScan(); StatusText.Text = "Scanning..."; };
            BtnPause.Click += (s, e) => TogglePause();
            BtnLogs.Click += (s, e) => { Directory.CreateDirectory(_engine.LogDir); Process.Start("explorer.exe", "\"" + _engine.LogDir + "\""); };
            BtnAdmin.Click += (s, e) => { if (Program.RestartElevated(_opt)) ExitApp(); };
            BtnSettings.Click += (s, e) => OpenSettings();
            BtnExport.Click += (s, e) => ExportReport();
            BtnIntel.Click += async (s, e) => await UpdateThreatData();
            BtnOpen.Click += (s, e) => OpenLocation();
            BtnCopy.Click += (s, e) => { if (!string.IsNullOrEmpty(DetailsBox.Text)) Clipboard.SetText(DetailsBox.Text); };
            BtnVT.Click += (s, e) => CheckVirusTotal();
            BtnTrust.Click += (s, e) => ToggleTrust();
            BtnKill.Click += (s, e) => { if (_selected is Item sel) EndProcess(sel); };
            BtnBlock.Click += (s, e) => { if (_selected is Item sel) ToggleBlock(sel); };
            RefreshBlocked();
            BtnGuide.Click += (s, e) => OpenGuide(_selected as Item);
            BtnWhatToDo.Click += (s, e) => OpenGuide(GuideItem());

            SetSelected(null);
            _settings = AppSettings.Load(_engine.BaseDir);
            _intervalSeconds = _opt.IntervalSet ? _opt.Interval : _settings.IntervalClamped;
            LoadHistory();
            if (string.IsNullOrEmpty(_opt.Screenshot))
            {
                CreateTray();
                StartAutoUpdateChecks();
                _engine.WatchUploads = _settings.WatchUploads || _opt.WatchUploads;   // screen-streaming check: only when chosen
                _engine.WriteEventLog = _settings.WriteEventLog;
                _engine.StartProcessWatch();   // remembers short-lived processes and exited parents between scans
            }

            // the scanner runs whether or not the window is shown (Start with Windows starts hidden in the tray)
            Dispatcher.BeginInvoke(new Action(StartScanner));
            Closing += OnClosing;
            // sign-out / shutdown: really exit instead of hiding in the tray, or Windows would wait for us
            if (Application.Current != null) Application.Current.SessionEnding += (s, e) => _exiting = true;
            Closed += (s, e) =>
            {
                _tray?.Dispose();
                _engine.StopProcessWatch();
                _tray = null;
                Application.Current.Shutdown();
            };

            if (!string.IsNullOrEmpty(_opt.Screenshot))
            {
                Tabs.SelectedIndex = _opt.ScreenshotTab;
                var shot = new DispatcherTimer { Interval = TimeSpan.FromSeconds(Math.Max(1, _opt.ScreenshotSeconds)) };
                if (_opt.ScreenshotTile >= 1 && _opt.ScreenshotTile <= 6)
                {
                    var tile = new[] { T1, T2, T3, T4, T5, T6 }[_opt.ScreenshotTile - 1];
                    var click = new DispatcherTimer { Interval = TimeSpan.FromSeconds(Math.Max(1, _opt.ScreenshotSeconds - 2)) };
                    click.Tick += (s, e) => { click.Stop(); ToggleTile(tile); };
                    click.Start();
                }
                shot.Tick += (s, e) =>
                {
                    shot.Stop();
                    if (_opt.ScreenshotSettings)
                    {
                        // self-test of the Settings dialog: show it without blocking, capture it, close everything
                        var dlg = new SettingsWindow(_settings, _engine, Process.GetCurrentProcess().MainModule.FileName, _opt.IntervalSet ? _opt.Interval : (int?)null)
                            { Owner = this, ShowActivated = false };
                        dlg.Show();
                        // capture once the trusted list has been checked and drawn
                        dlg.TrustListReady.ContinueWith(_ =>
                            Dispatcher.BeginInvoke(new Action(() => { SaveScreenshot(dlg, _opt.Screenshot); dlg.Close(); ExitApp(); }), DispatcherPriority.ApplicationIdle));
                    }
                    else if (_opt.ScreenshotGuide)
                    {
                        var g = new RedAlertGuideWindow(GuideItem(), (a, i) => { }) { Owner = this, ShowActivated = false, Height = 1100 };
                        g.ContentRendered += (s2, e2) =>
                            Dispatcher.BeginInvoke(new Action(() => { SaveScreenshot(g, _opt.Screenshot); g.Close(); ExitApp(); }), DispatcherPriority.ApplicationIdle);
                        g.Show();
                    }
                    else { SaveScreenshot(this, _opt.Screenshot); ExitApp(); }
                };
                shot.Start();
            }
        }

        // ------------------------------------------------------------------ tray / background mode
        private void CreateTray()
        {
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                using (var appIcon = System.Drawing.Icon.ExtractAssociatedIcon(exe))
                    _tray = new TrayIcon(appIcon);
            }
            catch (Exception) { _tray = null; return; }   // no tray: closing the window simply exits, as before

            _tray.OpenRequested += ShowFromTray;
            _tray.NotificationClicked += () => { ShowFromTray(); Tabs.SelectedIndex = TabEventsIdx; };
            _tray.ScanRequested += RequestScan;
            _tray.PauseRequested += TogglePause;
            _tray.SettingsRequested += () => { ShowFromTray(); OpenSettings(); };
            // after the menu click has finished: exiting disposes the tray and its menu
            _tray.ExitRequested += () => Dispatcher.BeginInvoke(new Action(ExitApp));
        }

        /// <summary>Shows and brings the window to the front (tray icon, notification, or a second start of the exe).</summary>
        public void ShowFromTray()
        {
            Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            Topmost = true; Topmost = false;   // reliably in front of other windows
        }

        /// <summary>Really stop the monitor (tray menu Exit, restart as Administrator, self-test).</summary>
        private void ExitApp()
        {
            _exiting = true;
            Close();
        }

        private void OnClosing(object sender, CancelEventArgs e)
        {
            if (!_exiting && _tray != null && _settings.KeepRunningInTray)
            {
                e.Cancel = true;
                Hide();
                if (!_trayHintShown)
                {
                    _trayHintShown = true;
                    _tray.Notify("Green", "HVNC Monitor is still running",
                        "Monitoring continues in the notification area. Right-click the icon and choose Exit to stop it.");
                }
                return;
            }
            _stop = true;
            _wake.Set();
        }

        private void TogglePause()
        {
            _paused = !_paused;
            BtnPause.Content = _paused ? "Resume" : "Pause";
            _tray?.SetPaused(_paused);
            if (_paused) _tray?.SetStatus("Gray", "paused");
            else RequestScan();
        }

        private void OpenSettings()
        {
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            var dlg = new SettingsWindow(_settings, _engine, exe, _opt.IntervalSet ? _opt.Interval : (int?)null);
            if (IsVisible) dlg.Owner = this;
            bool saved = dlg.ShowDialog() == true;
            if (!_opt.IntervalSet) _intervalSeconds = _settings.IntervalClamped;
            if (saved) StatusText.Text = "Settings saved.";
            if (saved) _engine.WriteEventLog = _settings.WriteEventLog;
            if (dlg.BlocksChanged) RefreshBlocked();
            if (saved && _engine.WatchingStarts) _engine.SetUploadWatch(_settings.WatchUploads);   // on/off right away
            if (saved || dlg.TrustChanged) RequestScan();   // new interval / trust list take effect now
            if (saved && _autoIntelTimer != null) _ = AutoUpdateThreatDataIfDue();   // just turned on: don't wait for the timer
        }

        /// <summary>One Windows notification per scan for findings that newly became red (or orange, if enabled).</summary>
        private void NotifyNewFindings(Snapshot s)
        {
            if (_tray == null || s.Events.Count == 0) return;
            var red = s.Events.Where(e => e.Level == "Red").ToList();
            var orange = s.Events.Where(e => e.Level == "Orange").ToList();
            if (red.Count > 0 && _settings.NotifyRed)
                _tray.Notify("Red", red.Count == 1 ? "Suspicious activity found" : red.Count + " suspicious findings", Summarize(red));
            else if (orange.Count > 0 && _settings.NotifyOrange)
                _tray.Notify("Orange", orange.Count == 1 ? "Unknown program found" : orange.Count + " unknown programs", Summarize(orange));
        }

        private static string Summarize(List<EventItem> items)
        {
            string first = items[0].Message ?? "";
            return items.Count == 1 ? first : first + "\n(+" + (items.Count - 1) + " more - click to see all)";
        }

        // ------------------------------------------------------------------ setup helpers
        private static string BuildPortGuide()
        {
            var lines = Engine.Ports.GroupBy(kv => kv.Value.Name).Select(g =>
            {
                string ports = string.Join(", ", g.Select(kv => kv.Key).OrderBy(p => p));
                string color;
                switch (g.First().Value.Kind)
                {
                    case "Malware": color = "always red"; break;
                    case "Rat": color = "red if program untrusted"; break;
                    case "Remote": color = "orange"; break;
                    case "Weak": color = "orange at most"; break;
                    default: color = "colour of the program"; break;
                }
                return g.Key.PadRight(30) + " " + ports.PadRight(22) + " " + color;
            }).OrderBy(s => s);
            return string.Join("\n", lines);
        }

        private ICollectionView SetView(System.Collections.IEnumerable col, DataGrid grid, bool sort)
        {
            var v = CollectionViewSource.GetDefaultView(col);
            if (sort)
            {
                v.SortDescriptions.Add(new SortDescription("LevelRank", ListSortDirection.Ascending));
                v.SortDescriptions.Add(new SortDescription("Process", ListSortDirection.Ascending));
            }
            v.Filter = Filter;
            grid.ItemsSource = col;
            return v;
        }

        private bool Filter(object o)
        {
            string t = _filterText;
            if (o is Item i)
            {
                if (_activeTile != null && !_tileFilters[_activeTile].Match(i)) return false;
                if (_onlyProblems && i.Level == "Green") return false;
                if (t.Length == 0) return true;
                return new[] { i.Process, i.Path, i.Signer, i.Remote, i.RemoteHost, i.ServiceText, i.Summary, i.PidText, i.Parent }
                    .Any(v => v != null && v.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0);
            }
            if (o is EventItem e)
            {
                if (_onlyProblems && e.Level == "Green") return false;
                return t.Length == 0 || (e.Message ?? "").IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0;
            }
            return true;
        }

        private void RefreshFilters() { foreach (var v in _views) v.Refresh(); }

        /// <summary>Click a tile: show only its rows and open the matching tab. Click it again (or null): show everything.</summary>
        private void ToggleTile(Border tile)
        {
            _activeTile = tile == null || tile == _activeTile ? null : tile;
            foreach (var t in _tileFilters.Keys) t.Tag = t == _activeTile ? "on" : null;
            if (_activeTile != null)
            {
                var f = _tileFilters[_activeTile];
                FilterChipText.Text = "Showing only: " + f.Label;
                FilterChip.Visibility = Visibility.Visible;
                Tabs.SelectedIndex = f.Tab(_lastSnap);
            }
            else FilterChip.Visibility = Visibility.Collapsed;
            RefreshFilters();
        }

        // ------------------------------------------------------------------ background scanner
        private void StartScanner()
        {
            _scanner = new Thread(ScanLoop) { IsBackground = true, Name = "HVNC scanner", Priority = ThreadPriority.BelowNormal };
            _scanner.Start();
        }

        private void RequestScan() { _scanNow = true; _wake.Set(); }

        private void ScanLoop()
        {
            while (!_stop)
            {
                if (!_paused || _scanNow)
                {
                    _scanNow = false;
                    try
                    {
                        var snap = _engine.Scan();
                        Dispatcher.BeginInvoke(new Action(() => { try { UpdateUi(snap); } catch (Exception ex) { StatusText.Text = "UI error: " + ex.Message; } }));
                    }
                    catch (Exception ex)
                    {
                        Dispatcher.BeginInvoke(new Action(() => StatusText.Text = "Scan error: " + ex.Message));
                    }
                }
                _wake.WaitOne(TimeSpan.FromSeconds(_intervalSeconds));
            }
        }

        // ------------------------------------------------------------------ UI updates
        private static SolidColorBrush Brush(string hex) => (SolidColorBrush)new BrushConverter().ConvertFromString(hex);

        private void SetTile(Border tile, TextBlock num, TextBlock sub, int value, string level, string subText)
        {
            num.Text = value.ToString();
            num.Foreground = Brush(LevelHex[level]);
            tile.BorderBrush = Brush(LevelHex[level]);
            if (!string.IsNullOrEmpty(subText)) sub.Text = subText;
        }

        private void SetSelected(object item)
        {
            _selected = item;
            var it = item as Item;
            if (it != null) { _selKey = it.Key; DetailsBox.Text = it.Details; }
            else if (item is EventItem ev) { _selKey = null; DetailsBox.Text = ev.TimeText + "  " + ev.LevelText + "\r\n\r\n" + ev.Message; }

            bool hasPath = it != null && !string.IsNullOrEmpty(it.Path);
            BtnOpen.IsEnabled = hasPath;
            BtnVT.IsEnabled = hasPath;
            BtnTrust.IsEnabled = hasPath;
            BtnKill.IsEnabled = it != null && it.Pid > 4;
            BtnGuide.IsEnabled = it != null && it.Level == "Red";
            BtnTrust.Content = hasPath && (it.Signer ?? "").StartsWith("Trusted by you") ? "Remove trust" : "Trust this program";
            BtnBlock.IsEnabled = hasPath && it.Category != "Desktop";
            BtnBlock.Content = hasPath && _blocked.Contains(it.Path) ? "Unblock network" : "Block network";
        }

        /// <summary>Alerts from earlier runs (logs\alerts.jsonl), shown in the timeline below this run's alerts.</summary>
        private void LoadHistory()
        {
            try
            {
                var old = AlertHistory.Load(_engine.LogDir, 2000);
                if (old.Count == 0) return;
                old.Add(new EventItem { Time = DateTime.Now, Level = "Gray", Message = "Alerts from before this start (kept in logs\\alerts.jsonl) are below this line" });
                UiSync.Prepend(_colEvt, old, 2001);
            }
            catch (Exception) { }
        }

        // ------------------------------------------------------------------ block network (Windows Firewall rule)
        private HashSet<string> _blocked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Reads this monitor's firewall rules off the UI thread (a PC can have many rules), then updates the button.</summary>
        private void RefreshBlocked()
        {
            // back to the UI thread through the Dispatcher: this also runs from the constructor, before the app's message
            // loop starts, when there is no synchronization context yet (TaskScheduler.FromCurrentSynchronizationContext
            // would throw there and crash the monitor on start)
            System.Threading.Tasks.Task.Run(() => BlockedPaths()).ContinueWith(t =>
            {
                if (t.Status != System.Threading.Tasks.TaskStatus.RanToCompletion) return;
                var paths = t.Result;
                try { Dispatcher.BeginInvoke(new Action(() => { _blocked = paths; SetSelected(_selected); })); }
                catch (Exception) { }   // window already closed
            });
        }

        private static HashSet<string> BlockedPaths() =>
            new HashSet<string>(Firewall.List().Select(r => r.Path).Where(p => !string.IsNullOrEmpty(p)), StringComparer.OrdinalIgnoreCase);

        /// <param name="blockOnly">From the red-alert guide: never unblock, only block.</param>
        private void ToggleBlock(Item i, bool blockOnly = false)
        {
            if (i == null) return;
            if (string.IsNullOrEmpty(i.Path)) { Message("This row has no program file, so its network cannot be blocked."); return; }
            if (blockOnly && _blocked.Contains(i.Path)) { Message(System.IO.Path.GetFileName(i.Path) + " is already blocked from the network."); return; }
            if (!_engine.IsAdmin)
            {
                Message("Blocking a program's network changes Windows Firewall, which needs Administrator rights.\n\nUse \"Restart as Administrator\" first.");
                return;
            }
            string name = System.IO.Path.GetFileName(i.Path);
            string error;
            if (_blocked.Contains(i.Path))
            {
                if (MessageBox.Show(DialogOwner, "Remove the network block for " + name + "?\n\n" + i.Path + "\n\nIt can connect to the internet again.",
                        "Unblock network", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                error = Firewall.Unblock(i.Path);
            }
            else
            {
                string msg = "Block all outgoing network connections of " + name + "?\n\n" + i.Path + "\n\n" +
                             "This adds a Windows Firewall rule named \"" + Firewall.RuleName(i.Path) + "\". The program keeps running but " +
                             "cannot connect out any more. Connections that are already open can stay open until the program reconnects: " +
                             "end the process as well to cut them now.\n\nYou can remove the rule later in Settings > Blocked programs.";
                string win = Environment.GetEnvironmentVariable("windir");
                if (!string.IsNullOrEmpty(win) && i.Path.StartsWith(win.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                    msg += "\n\nCAREFUL: this is a Windows program. Blocking it can break Windows features (updates, sign-in, browsing) for every program that uses it.";
                else if (i.Level == "Green")
                    msg += "\n\nThis program is trusted (green). Block it only if you know why.";
                if (MessageBox.Show(DialogOwner, msg, "Block network", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
                error = Firewall.Block(i.Path);
            }
            _blocked = BlockedPaths();
            SetSelected(_selected);
            if (error != null) { Message(error); return; }
            StatusText.Text = (_blocked.Contains(i.Path) ? "Blocked the network of " : "Removed the network block of ") + name;
            _engine.LogAction(StatusText.Text + " (" + i.Path + ")");
            SetSelected(_selected);
        }

        private void RestoreSelection()
        {
            if (_selKey == null) return;
            foreach (var (grid, col) in new[] { (GridNet, _colNet), (GridProc, _colProc), (GridDesk, _colDesk), (GridStartup, _colStart) })
            {
                if (!grid.IsVisible) continue;
                if (grid.SelectedItem is Item cur && cur.Key == _selKey) { DetailsBox.Text = cur.Details; return; }
                var found = UiSync.Find(col, _selKey);
                if (found != null) grid.SelectedItem = found;
            }
        }

        private void UpdateUi(Snapshot s)
        {
            _lastSnap = s;
            UiSync.Sync(_colNet, s.Connections);
            UiSync.Sync(_colProc, s.Processes);
            UiSync.Sync(_colDesk, s.Desktops);
            UiSync.Sync(_colStart, s.Startup);
            if (s.Events.Count > 0) UiSync.Prepend(_colEvt, s.Events, 2000);
            RestoreSelection();

            string c1, c2, icon;
            switch (s.Health)
            {
                case "Red": c1 = "#7F1D1D"; c2 = "#DC2626"; icon = "!"; break;
                case "Orange": c1 = "#78350F"; c2 = "#D97706"; icon = "?"; break;
                default: c1 = "#14532D"; c2 = "#16A34A"; icon = "OK"; break;
            }
            G1.Color = (Color)ColorConverter.ConvertFromString(c1);
            G2.Color = (Color)ColorConverter.ConvertFromString(c2);
            HealthIcon.Text = icon;
            HealthIcon.FontSize = icon == "OK" ? 20 : 30;
            HealthTitle.Text = s.Headline;
            BtnWhatToDo.Visibility = s.Health == "Red" ? Visibility.Visible : Visibility.Collapsed;
            HealthSub.Text = s.Subline;
            Title = "HVNC Monitor - " + s.Headline;

            if (s.HiddenDesktops > 0) SetTile(T1, T1N, T1S, s.HiddenDesktops, "Red", "HVNC sign - see the Desktops tab");
            else SetTile(T1, T1N, T1S, 0, "Green", "only normal desktops");

            int red = s.ProcRed + s.ConnRed;
            SetTile(T2, T2N, T2S, red, red > 0 ? "Red" : "Green", s.ProcRed + " programs, " + s.ConnRed + " connections");
            SetTile(T3, T3N, T3S, s.ProcOrange, s.ProcOrange > 0 ? "Orange" : "Green", s.ProcGreen + " trusted programs running");

            string l443 = s.Web443Red > 0 ? "Red" : s.Web443Orange > 0 ? "Orange" : "Green";
            SetTile(T4, T4N, T4S, s.Web443, l443, s.Web443Trusted + " trusted, " + s.Web443Orange + " unknown, " + s.Web443Red + " suspicious");

            string lrem = s.RemoteRed > 0 || s.KnownC2 > 0 ? "Red" : s.RemoteAccess > 0 ? "Orange" : "Green";
            SetTile(T5, T5N, T5S, s.RemoteAccess, lrem,
                s.KnownC2 > 0 ? s.KnownC2 + " to KNOWN attacker servers" : s.RemoteAccess > 0 ? "open or active - see Network tab" : "none open or active");

            SetTile(T6, T6N, T6S, s.ProcGray, "Gray", s.IsAdmin ? "protected system processes" : "restart as Administrator to check");

            if (!_intelBusy)
                StatusText.Text = string.Format("Last scan {0:HH:mm:ss} ({1:n1} s)   |   refresh every {2} s   |   Administrator: {3}   |   {4} programs, {5} watched connections   |   {6}",
                    s.Time, s.ScanMs / 1000, _intervalSeconds, s.IsAdmin ? "yes" : "no", s.Processes.Count, s.Connections.Count, s.IntelStatus);
            BtnIntel.ToolTip = s.IntelStatus + "\nDownloads the daily list of known attacker servers (abuse.ch ThreatFox + Feodo Tracker)." +
                               "\nNothing about this PC is sent; the comparison happens locally.";

            if (!_paused) _tray?.SetStatus(s.Health, s.Headline);
            NotifyNewFindings(s);
            if (s.Events.Any(e => e.Level == "Red"))
            {
                SystemSounds.Exclamation.Play();
                if (!s.First && IsVisible) Activate();
            }
        }

        // ------------------------------------------------------------------ automatic threat-data update (opt-in)
        private DispatcherTimer _autoIntelTimer;
        private DateTime? _lastAutoIntelAttemptUtc;
        private bool _autoIntelBusy;

        /// <summary>First check a minute after start (the network may not be up at sign-in), then every 10 minutes.
        /// Whether it actually downloads is decided by ThreatIntel.ShouldAutoUpdate (off unless turned on in Settings).</summary>
        private void StartAutoUpdateChecks()
        {
            _autoIntelTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(1) };
            _autoIntelTimer.Tick += async (s, e) =>
            {
                _autoIntelTimer.Interval = TimeSpan.FromMinutes(10);
                await AutoUpdateThreatDataIfDue();
            };
            _autoIntelTimer.Start();
            Closed += (s, e) => _autoIntelTimer.Stop();
        }

        private async System.Threading.Tasks.Task AutoUpdateThreatDataIfDue()
        {
            var now = DateTime.UtcNow;
            if (_intelBusy || _autoIntelBusy ||
                !ThreatIntel.ShouldAutoUpdate(now, _settings.AutoUpdateThreatData, _engine.Intel.Generated, _lastAutoIntelAttemptUtc))
                return;
            _lastAutoIntelAttemptUtc = now;
            _autoIntelBusy = true;
            try
            {
                var r = await ThreatIntel.DownloadAsync(_engine.BaseDir, _opt.IntelUrl);
                ThreatIntel.LogUpdate(_engine.LogDir, "automatic: " + r.Message);
                if (r.Ok) RequestScan();   // quiet either way: the status bar shows the data age
            }
            catch (Exception ex) { ThreatIntel.LogUpdate(_engine.LogDir, "automatic: failed - " + ex.Message); }
            finally { _autoIntelBusy = false; }
        }

        // ------------------------------------------------------------------ buttons
        private bool _intelBusy;

        private async System.Threading.Tasks.Task UpdateThreatData()
        {
            if (_intelBusy) return;
            if (_autoIntelBusy) { StatusText.Text = "The threat data is being updated automatically right now - try again in a moment."; return; }
            _intelBusy = true;
            BtnIntel.IsEnabled = false;
            StatusText.Text = "Downloading threat data (can take up to a minute if GitHub is refreshing it)...";
            try
            {
                var r = await ThreatIntel.DownloadAsync(_engine.BaseDir, _opt.IntelUrl);
                ThreatIntel.LogUpdate(_engine.LogDir, "manual: " + r.Message);
                StatusText.Text = r.Message;
                if (r.Ok) RequestScan();
                else Message(r.Message + "\n\nThe monitor keeps working with the data it already has.");
            }
            finally
            {
                _intelBusy = false;
                BtnIntel.IsEnabled = true;
            }
        }

        private void ExportReport()
        {
            var snap = _lastSnap;
            if (snap == null) return;
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                FileName = "hvnc-report-" + DateTime.Now.ToString("yyyy-MM-dd_HH-mm") + ".csv",
                Filter = "CSV file (*.csv)|*.csv"
            };
            if (dlg.ShowDialog(DialogOwner) != true) return;
            try
            {
                Report.WriteCsv(dlg.FileName, snap);
                StatusText.Text = "Report saved: " + dlg.FileName;
            }
            catch (Exception ex) { Message("Could not save the report:\n" + ex.Message); }
        }

        private void OpenLocation()
        {
            if (_selected is Item i && !string.IsNullOrEmpty(i.Path) && File.Exists(i.Path))
                Process.Start("explorer.exe", "/select,\"" + i.Path + "\"");
        }

        private void CheckVirusTotal()
        {
            if (!(_selected is Item i) || string.IsNullOrEmpty(i.Path)) return;
            try { Process.Start(new ProcessStartInfo("https://www.virustotal.com/gui/file/" + Engine.ComputeHash(i.Path)) { UseShellExecute = true }); }
            catch (Exception ex) { Message("Could not read the file:\n" + ex.Message); }
        }

        private void ToggleTrust()
        {
            if (!(_selected is Item i) || string.IsNullOrEmpty(i.Path)) return;
            try
            {
                if ((string)BtnTrust.Content == "Remove trust")
                {
                    _engine.RemoveUserTrust(i.Path);
                    StatusText.Text = "Removed trust for " + i.Path;
                }
                else
                {
                    string msg = "Mark this file as trusted?\n\n" + i.Path +
                                 "\n\nOnly do this for programs you recognise. Red findings (hidden desktop, injection, etc.) are still shown.";
                    if (MessageBox.Show(this, msg, "Trust this program", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                    _engine.AddUserTrust(i.Path);
                    StatusText.Text = "Trusted: " + i.Path;
                }
                RequestScan();
            }
            catch (Exception ex) { Message("Could not update the trust list:\n" + ex.Message); }
        }

        // ------------------------------------------------------------------ red-alert guide
        private RedAlertGuideWindow _guide;

        /// <summary>The selected row if it is red, otherwise the most important red finding (hidden desktop first).</summary>
        private Item GuideItem()
        {
            if (_selected is Item sel && sel.Level == "Red") return sel;
            var s = _lastSnap;
            if (s == null) return null;
            return s.Desktops.Concat(s.Processes).Concat(s.Connections).Concat(s.Startup).FirstOrDefault(i => i.Level == "Red");
        }

        private void OpenGuide(Item item)
        {
            _guide?.Close();
            _guide = new RedAlertGuideWindow(item, RunGuideAction);
            if (IsVisible) _guide.Owner = this;
            _guide.Closed += (s, e) => _guide = null;
            _guide.Show();
        }

        private void RunGuideAction(GuideAction action, Item item)
        {
            try
            {
                switch (action)
                {
                    case GuideAction.OpenNetworkSettings: OpenUri("ms-settings:network-status", "ncpa.cpl"); break;
                    case GuideAction.OpenWindowsSecurity: OpenUri("windowsdefender://threat/", "ms-settings:windowsdefender"); break;
                    case GuideAction.ExportReport: ExportReport(); break;
                    case GuideAction.OpenLogs: Directory.CreateDirectory(_engine.LogDir); Process.Start("explorer.exe", "\"" + _engine.LogDir + "\""); break;
                    case GuideAction.EndProcess: if (item != null) EndProcess(item); break;
                    case GuideAction.BlockNetwork: if (item != null) ToggleBlock(item, blockOnly: true); break;
                    case GuideAction.CopyDetails: if (item != null) Clipboard.SetText(item.Details); break;
                }
            }
            catch (Exception ex) { Message("That did not work:\n" + ex.Message); }
        }

        /// <summary>Opens a Windows settings page / app link (local only), with a fallback for older Windows.</summary>
        private static void OpenUri(string uri, string fallback)
        {
            try { Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true }); }
            catch (Exception) { Process.Start(new ProcessStartInfo(fallback) { UseShellExecute = true }); }
        }

        private void EndProcess(Item i)
        {
            if (i == null || i.Pid <= 4) return;
            string msg = "End process " + i.Process + " (PID " + i.Pid + ")?\n\n" + i.Path +
                         "\n\nUnsaved work in that program will be lost. This does not remove malware from the disk - run a full antivirus scan as well.";
            if (MessageBox.Show(DialogOwner, msg, "End process", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            try
            {
                using (var p = Process.GetProcessById(i.Pid))
                {
                    // the row (or an open guide) may be older than the process list: never end a different
                    // program that has since been given the same PID
                    string runningPath = null;
                    try { runningPath = p.MainModule?.FileName; } catch (Exception) { }
                    if (!Engine.IsSameProgram(p.ProcessName, runningPath, i))
                    {
                        Message(i.Process + " (PID " + i.Pid + ") has already ended. Nothing was stopped.");
                        RequestScan();
                        return;
                    }
                    p.Kill();
                }
                StatusText.Text = "Ended " + i.Process + " (PID " + i.Pid + ")";
                RequestScan();
            }
            catch (ArgumentException) { Message(i.Process + " (PID " + i.Pid + ") has already ended."); RequestScan(); }
            catch (Exception ex) { Message("Could not end the process:\n" + ex.Message + "\n\nTry 'Restart as Administrator'."); }
        }

        /// <summary>Owner for message boxes: the main window, or the guide while the main window is hidden in the tray.</summary>
        private Window DialogOwner => IsVisible || _guide == null ? this : (Window)_guide;

        private void Message(string text) => MessageBox.Show(DialogOwner, text, "HVNC Monitor");

        // ------------------------------------------------------------------ self-test screenshot
        private static void SaveScreenshot(Window win, string file)
        {
            try
            {
                var content = (FrameworkElement)win.Content;
                int w = (int)content.ActualWidth + 32, h = (int)content.ActualHeight + 32;
                var dv = new DrawingVisual();
                using (var dc = dv.RenderOpen())
                {
                    dc.DrawRectangle(win.Background, null, new Rect(0, 0, w, h));
                    dc.DrawRectangle(new VisualBrush(content), null, new Rect(16, 16, content.ActualWidth, content.ActualHeight));
                }
                var bmp = new RenderTargetBitmap(w, h, 96, 96, PixelFormats.Pbgra32);
                bmp.Render(dv);
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(bmp));
                using (var fs = File.Create(file)) enc.Save(fs);
            }
            catch (Exception ex) { File.WriteAllText(file + ".err.txt", ex.ToString()); }
        }
    }

    internal static class Report
    {
        public static void WriteCsv(string file, Snapshot snap)
        {
            var rows = snap.Desktops.Concat(snap.Connections).Concat(snap.Processes).Concat(snap.Startup).OrderBy(i => i.LevelRank).ToList();
            var sb = new StringBuilder();
            sb.AppendLine("\"Category\",\"Status\",\"Program\",\"PID\",\"Direction\",\"Service\",\"Local\",\"Remote\",\"RemoteHost\",\"Connections\",\"SignedBy\",\"StartedBy\",\"Path\",\"Why\",\"AllReasons\",\"CommandLine\",\"KnownThreat\"");
            foreach (var i in rows)
            {
                var f = new[] { i.Category, i.LevelText, i.Process, i.PidText, i.Direction, i.ServiceText, i.Local, i.Remote, i.RemoteHost,
                                i.Count > 0 ? i.Count.ToString() : "", i.Signer, i.Parent, i.Path, i.Summary,
                                (i.Reasons ?? "").Replace("\r\n", " | "), i.CommandLine, i.Threat };
                sb.AppendLine(string.Join(",", f.Select(v => "\"" + (v ?? "").Replace("\"", "\"\"") + "\"")));
            }
            File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
        }
    }
}
