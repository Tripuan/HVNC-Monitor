using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AntiHvnc
{
    /// <summary>Settings dialog: background protection, scanning, notifications and the trusted-programs list.</summary>
    internal sealed class SettingsWindow : Window
    {
        private readonly AppSettings _settings;
        private readonly Engine _engine;
        private readonly string _baseDir, _exePath;
        private readonly bool _isAdmin;
        private readonly CheckBox _start, _red, _orange, _tray, _autoIntel, _uploads, _eventLog;
        private readonly bool _eventLogWas;
        private readonly TextBlock _startNote;
        private readonly bool _startWas;
        private readonly ComboBox _interval;
        private readonly ListBox _trusted, _blockedList;
        private readonly Button _remove, _unblock;

        /// <summary>True when a network block was removed here (the main window refreshes its button).</summary>
        public bool BlocksChanged { get; private set; }

        /// <summary>True when a program was removed from the trusted list (takes effect even on Cancel).</summary>
        public bool TrustChanged { get; private set; }

        /// <summary>Completes when the trusted list has been checked and shown (it hashes files in the background).</summary>
        public System.Threading.Tasks.Task TrustListReady { get; private set; }

        private static readonly Brush Bg = new SolidColorBrush(Color.FromRgb(0x0D, 0x11, 0x17));
        private static readonly Brush Fg = new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3));
        private static readonly Brush Dim = new SolidColorBrush(Color.FromRgb(0x8B, 0x94, 0x9E));
        private static readonly Brush Warn = new SolidColorBrush(Color.FromRgb(0xE3, 0xA3, 0x3B));

        /// <param name="cliInterval">The --interval value when given on the command line (it overrides the setting).</param>
        public SettingsWindow(AppSettings settings, Engine engine, string exePath, int? cliInterval)
        {
            _settings = settings; _engine = engine; _baseDir = engine.BaseDir; _exePath = exePath; _isAdmin = engine.IsAdmin;
            bool isAdmin = _isAdmin;
            Title = "HVNC Monitor - Settings";
            Width = 600; SizeToContent = SizeToContent.Height; ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = Bg; Foreground = Fg; FontSize = 13;

            var panel = new StackPanel { Margin = new Thickness(20) };
            panel.Children.Add(Heading("Background protection"));

            string registered = null;
            try { registered = StartupTask.RegisteredCommand(); } catch (Exception) { }
            _startWas = registered != null && SamePath(registered, exePath);
            _start = Check("Start with Windows (in the tray, as Administrator)", _startWas || registered != null);
            panel.Children.Add(_start);
            _startNote = Note("Creates a Task Scheduler task named \"" + StartupTask.TaskName + "\" that starts this copy of the monitor when you sign in. Turning it off removes the task." +
                              (StartupTask.IsInUserWritableFolder(exePath) ? " Best used from a copy under Program Files: this folder can be changed by other programs." : ""));
            panel.Children.Add(_startNote);
            if (registered != null && !_startWas)
            {
                _startNote.Text = "The start-up task points to another copy: " + registered + ". Saving with this box ticked points it to this copy.";
                _startNote.Foreground = Warn;
            }
            if (!isAdmin)
            {
                _start.IsEnabled = false;
                panel.Children.Add(Note("Changing this needs Administrator rights: use \"Restart as Administrator\" first.", Warn));
            }

            _tray = Check("Keep running in the tray when the window is closed", settings.KeepRunningInTray);
            panel.Children.Add(_tray);
            panel.Children.Add(Note("Use Exit in the tray menu to stop monitoring."));

            panel.Children.Add(Heading("Scanning"));
            var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 2, 0, 2) };
            row.Children.Add(new TextBlock { Text = "Scan every", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) });
            _interval = new ComboBox { Width = 90 };
            int current = cliInterval ?? settings.IntervalClamped;
            foreach (int s in AppSettings.IntervalChoices) _interval.Items.Add(new ComboBoxItem { Content = s + " s", Tag = s });
            if (Array.IndexOf(AppSettings.IntervalChoices, current) < 0)
                _interval.Items.Add(new ComboBoxItem { Content = current + " s", Tag = current });
            foreach (ComboBoxItem it in _interval.Items) if ((int)it.Tag == current) _interval.SelectedItem = it;
            row.Children.Add(_interval);
            panel.Children.Add(row);
            if (cliInterval != null)
            {
                _interval.IsEnabled = false;
                panel.Children.Add(Note("Set by the --interval option this monitor was started with.", Warn));
            }
            else panel.Children.Add(Note("Shorter catches short-lived activity sooner but uses a little more CPU. 3 s is the default."));
            _uploads = Check("Watch for screen streaming (steady uploads)", settings.WatchUploads);
            panel.Children.Add(_uploads);
            panel.Children.Add(Note("Measures how fast each program sends data, to spot a hidden desktop being streamed to an attacker. " +
                                    "This turns on Windows' byte counters for each connection (in memory only; turned off again when the monitor stops)."));
            if (!isAdmin) panel.Children.Add(Note("Works only as Administrator: use \"Restart as Administrator\" for it to take effect.", Warn));

            panel.Children.Add(Heading("Notifications"));
            _red = Check("Notify me about new SUSPICIOUS (red) findings", settings.NotifyRed);
            _orange = Check("Also notify me about new UNKNOWN (orange) programs", settings.NotifyOrange);
            panel.Children.Add(_red);
            panel.Children.Add(_orange);
            _eventLog = Check("Also write alerts to the Windows Event Log", settings.WriteEventLog && EventLogOutput.SourceExists());
            _eventLogWas = _eventLog.IsChecked == true;
            panel.Children.Add(_eventLog);
            panel.Children.Add(Note("For companies that collect alerts in their monitoring: Application log, source \"" + EventLogOutput.Source +
                                    "\" (event 1001 = suspicious, 1002 = unknown, 1003 = information). Turning it on registers that source " +
                                    "with Windows; turning it off removes it again. Everyone who uses this PC can read the Event Log, and alerts " +
                                    "name programs and their folders. The Alerts timeline itself is always kept in logs\\alerts.jsonl."));
            if (!isAdmin)
            {
                _eventLog.IsEnabled = false;
                panel.Children.Add(Note("Changing this needs Administrator rights: use \"Restart as Administrator\" first.", Warn));
            }

            panel.Children.Add(Heading("Threat data"));
            _autoIntel = Check("Update the threat data automatically once a day", settings.AutoUpdateThreatData);
            panel.Children.Add(_autoIntel);
            panel.Children.Add(Note("Downloads one public file from this project's GitHub page (about 4 MB) when your copy is more than a day old. " +
                                    "Nothing about this PC is sent. Off: the monitor never goes online by itself; use Update threat data instead."));

            _trustedHeading = Heading("Trusted programs");
            panel.Children.Add(_trustedHeading);
            panel.Children.Add(Note("Unsigned programs you marked as trusted (\"Trust this program\"). They show green only while the file is unchanged. " +
                                    "Removing one makes it show its normal colour again. Red findings are always shown, trusted or not.", null, 0));
            _trusted = MakeList();
            _trusted.SelectionChanged += (s, e) => UpdateListButton(_trusted, _remove, "Remove from trusted", true);
            panel.Children.Add(_trusted);
            _remove = ListButton();
            _remove.Click += (s, e) => RemoveSelected();
            panel.Children.Add(_remove);
            TrustListReady = LoadTrustedAsync();

            _blockedHeading = Heading("Blocked programs");
            panel.Children.Add(_blockedHeading);
            panel.Children.Add(Note("Programs whose outgoing connections you blocked with \"Block network\" (Windows Firewall rules in the group \"" +
                                    Firewall.Group + "\"). Removing one lets it connect again.", null, 0));
            _blockedList = MakeList();
            _blockedList.SelectionChanged += (s, e) => UpdateListButton(_blockedList, _unblock, "Remove block", _isAdmin);
            panel.Children.Add(_blockedList);
            _unblock = ListButton();
            _unblock.Click += (s, e) => RemoveBlock();
            panel.Children.Add(_unblock);
            if (!isAdmin) panel.Children.Add(Note("Removing a block needs Administrator rights: use \"Restart as Administrator\" first.", Warn));
            FillBlocked();

            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 18, 0, 0) };
            var save = new Button { Content = "Save", MinWidth = 90, Padding = new Thickness(10, 4, 10, 4), IsDefault = true };
            var cancel = new Button { Content = "Cancel", MinWidth = 90, Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0), IsCancel = true };
            save.Click += (s, e) => Save();
            buttons.Children.Add(save);
            buttons.Children.Add(cancel);
            panel.Children.Add(buttons);
            // small screens: scroll instead of pushing Save off the screen
            MaxHeight = SystemParameters.WorkArea.Height;
            Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        }

        // ------------------------------------------------------------------ lists (trusted / blocked programs)
        private TextBlock _trustedHeading, _blockedHeading;
        private const double ListMaxHeight = 230;   // about four entries; more entries scroll

        /// <summary>A list that grows with its entries up to <see cref="ListMaxHeight"/>, then scrolls smoothly (never shows half an entry stuck).</summary>
        private static ListBox MakeList()
        {
            var lb = new ListBox
            {
                MinHeight = 40, MaxHeight = ListMaxHeight,
                Background = new SolidColorBrush(Color.FromRgb(0x16, 0x1B, 0x22)), Foreground = Fg,
                BorderBrush = new SolidColorBrush(Color.FromRgb(0x30, 0x36, 0x3D)), Margin = new Thickness(0, 6, 0, 6),
                HorizontalContentAlignment = HorizontalAlignment.Stretch
            };
            ScrollViewer.SetHorizontalScrollBarVisibility(lb, ScrollBarVisibility.Disabled);
            ScrollViewer.SetVerticalScrollBarVisibility(lb, ScrollBarVisibility.Auto);
            ScrollViewer.SetCanContentScroll(lb, false);   // pixel scrolling instead of whole entries
            return lb;
        }

        private static Button ListButton() =>
            new Button { Content = "Select one above to remove it", Padding = new Thickness(10, 3, 10, 3), HorizontalAlignment = HorizontalAlignment.Left, IsEnabled = false };

        private static void UpdateListButton(ListBox list, Button button, string action, bool allowed)
        {
            bool selected = list.SelectedItem is ListBoxItem it && it.Tag is string;
            button.IsEnabled = selected && allowed;
            button.Content = selected ? action : "Select one above to remove it";
        }

        /// <summary>One entry: the path, and a smaller second line; full width, with a line between entries.</summary>
        private static ListBoxItem Row(string main, string sub, Brush subColor, string tag)
        {
            var text = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 5, 4, 5) };
            text.Inlines.Add(new System.Windows.Documents.Run(main));
            if (!string.IsNullOrEmpty(sub))
            {
                text.Inlines.Add(new System.Windows.Documents.LineBreak());
                text.Inlines.Add(new System.Windows.Documents.Run(sub) { Foreground = subColor ?? Dim, FontSize = 12 });
            }
            return new ListBoxItem
            {
                Content = text, Tag = tag, BorderThickness = new Thickness(0, 0, 0, 1),
                BorderBrush = new SolidColorBrush(Color.FromRgb(0x26, 0x2C, 0x34))
            };
        }

        private static ListBoxItem InfoRow(string text, Brush color) =>
            new ListBoxItem { Content = new TextBlock { Text = text, Foreground = color, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(4, 5, 4, 5) }, IsEnabled = false };

        /// <summary>"Trusted programs (5) - scroll for more" once the list is longer than it can show.</summary>
        private static void SetCount(TextBlock heading, string title, ListBox list, int count)
        {
            heading.Text = count > 0 ? title + " (" + count + ")" : title;
            list.Dispatcher.BeginInvoke(new Action(() =>
            {
                if (count > 0 && list.ActualHeight >= ListMaxHeight - 1) heading.Text = title + " (" + count + ") - scroll the list for more";
            }), System.Windows.Threading.DispatcherPriority.Loaded);
        }

        /// <summary>Hashes the trusted files off the UI thread (they may be big or on a slow drive), then shows them.</summary>
        private System.Threading.Tasks.Task LoadTrustedAsync()
        {
            ShowPlaceholder("Checking the trusted files...");
            return System.Threading.Tasks.Task.Run(() =>
                {
                    var list = _engine.ListUserTrust(out string error);
                    return Tuple.Create(list, error);
                })
                .ContinueWith(t => FillTrusted(t.Result.Item1, t.Result.Item2),
                    System.Threading.Tasks.TaskScheduler.FromCurrentSynchronizationContext());
        }

        private void ShowPlaceholder(string text)
        {
            _trusted.Items.Clear();
            _trusted.Items.Add(InfoRow(text, Dim));
            UpdateListButton(_trusted, _remove, "Remove from trusted", true);
            SetCount(_trustedHeading, "Trusted programs", _trusted, 0);
        }

        private void FillTrusted(System.Collections.Generic.List<Engine.TrustedProgram> list, string error)
        {
            _trusted.Items.Clear();
            if (error != null)
            {
                _trusted.Items.Add(InfoRow("trusted.json could not be read (" + error + "). Nothing in it is trusted until it is fixed or deleted.", Warn));
                UpdateListButton(_trusted, _remove, "Remove from trusted", true);
                return;
            }
            foreach (var t in list) _trusted.Items.Add(Row(t.Path, t.Status, t.Matches ? Dim : Warn, t.Path));
            if (_trusted.Items.Count == 0) { ShowPlaceholder("No trusted programs."); return; }
            UpdateListButton(_trusted, _remove, "Remove from trusted", true);
            SetCount(_trustedHeading, "Trusted programs", _trusted, list.Count);
        }

        /// <summary>Reads the firewall off the UI thread (a PC can have many rules), then shows this monitor's rules.</summary>
        private void FillBlocked()
        {
            _blockedList.Items.Clear();
            _blockedList.Items.Add(InfoRow("Reading Windows Firewall...", Dim));
            UpdateListButton(_blockedList, _unblock, "Remove block", _isAdmin);
            System.Threading.Tasks.Task.Run(() => { var l = Firewall.List(out string e); return Tuple.Create(l, e); })
                .ContinueWith(t => ShowBlocked(t.Result.Item1, t.Result.Item2), System.Threading.Tasks.TaskScheduler.FromCurrentSynchronizationContext());
        }

        private void ShowBlocked(System.Collections.Generic.List<BlockRule> rules, string error)
        {
            _blockedList.Items.Clear();
            if (error != null)
            {
                _blockedList.Items.Add(InfoRow(error, Warn));
                return;
            }
            foreach (var r in rules) _blockedList.Items.Add(Row(r.Path ?? "(no program)", r.Name, Dim, r.Name));
            if (_blockedList.Items.Count == 0) _blockedList.Items.Add(InfoRow("No blocked programs.", Dim));
            UpdateListButton(_blockedList, _unblock, "Remove block", _isAdmin);
            SetCount(_blockedHeading, "Blocked programs", _blockedList, rules.Count);
        }

        private void RemoveBlock()
        {
            if (!(_blockedList.SelectedItem is ListBoxItem item) || !(item.Tag is string rule)) return;
            if (MessageBox.Show(this, "Remove this network block? The program can connect again.\n\n" + rule, Title,
                    MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            string error = Firewall.Remove(rule);
            if (error != null) { MessageBox.Show(this, error, Title); return; }
            _engine.LogAction("Removed the network block rule \"" + rule + "\"");
            BlocksChanged = true;
            FillBlocked();
        }

        private void RemoveSelected()
        {
            if (!(_trusted.SelectedItem is ListBoxItem item) || !(item.Tag is string path)) return;
            if (MessageBox.Show(this, "Remove this program from the trusted list?\n\n" + path, Title,
                    MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            try
            {
                _engine.RemoveUserTrust(path);
                TrustChanged = true;
                _trusted.Items.Remove(item);   // no need to re-check the other files
                int left = _trusted.Items.OfType<ListBoxItem>().Count(i => i.Tag is string);
                if (left == 0) ShowPlaceholder("No trusted programs.");
                else SetCount(_trustedHeading, "Trusted programs", _trusted, left);
                UpdateListButton(_trusted, _remove, "Remove from trusted", true);
            }
            catch (Exception ex) { MessageBox.Show(this, "Could not update the trusted list:\n" + ex.Message, Title); }
        }

        private void Save()
        {
            // work on a copy: the running monitor only takes the new values once they are safely stored
            // (one of them, automatic update, allows network access)
            var updated = _settings.Clone();
            updated.KeepRunningInTray = _tray.IsChecked == true;
            updated.NotifyRed = _red.IsChecked == true;
            updated.NotifyOrange = _orange.IsChecked == true;
            updated.AutoUpdateThreatData = _autoIntel.IsChecked == true;
            updated.WatchUploads = _uploads.IsChecked == true;
            // Event Log: register / remove the source first (Administrator); keep the setting in step with what happened
            bool wantLog = _eventLog.IsChecked == true;
            if (_eventLog.IsEnabled && wantLog != _eventLogWas)
            {
                string err = wantLog ? EventLogOutput.Enable() : EventLogOutput.Disable();
                if (err != null) { MessageBox.Show(this, err, Title); wantLog = _eventLogWas; }
                else _engine.LogAction(wantLog ? "Turned on Event Log output (source registered)" : "Turned off Event Log output (source removed)");
            }
            updated.WriteEventLog = wantLog;
            if (_interval.IsEnabled && _interval.SelectedItem is ComboBoxItem sel) updated.ScanIntervalSeconds = (int)sel.Tag;
            try { updated.Save(_baseDir); }
            catch (Exception ex) { MessageBox.Show(this, "Could not save the settings:\n" + ex.Message, Title); return; }
            _settings.CopyFrom(updated);

            if (_isAdmin)
            {
                bool want = _start.IsChecked == true;
                if (want && !_startWas && StartupTask.IsInUserWritableFolder(_exePath))
                {
                    string msg = "This copy of HVNC Monitor is in a folder that programs running under your account can change:\n\n" +
                                 Path.GetDirectoryName(_exePath) + "\n\n" +
                                 "Start with Windows runs it as Administrator. If another program replaced AntiHVNC.exe there, " +
                                 "that program would also start as Administrator every time you sign in.\n\n" +
                                 "Safer: copy AntiHVNC.exe to a folder under Program Files (for example C:\\Program Files\\HVNC Monitor), " +
                                 "start it from there and turn this on from that copy.\n\n" +
                                 "Turn on Start with Windows for this folder anyway?";
                    if (MessageBox.Show(this, msg, Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
                        want = false;
                }
                try
                {
                    switch (StartupTask.Decide(want, _startWas, _startWas || StartupTask.RegisteredCommand() != null))
                    {
                        case StartupTask.Change.Register: StartupTask.Register(_exePath); break;
                        case StartupTask.Change.Unregister: StartupTask.Unregister(); break;
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "The other settings were saved, but Start with Windows could not be changed:\n\n" + ex.Message, Title);
                }
            }
            DialogResult = true;
        }

        private static bool SamePath(string a, string b)
        {
            try { return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase); }
            catch (Exception) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }
        }

        private static TextBlock Heading(string t) =>
            new TextBlock { Text = t, FontWeight = FontWeights.SemiBold, FontSize = 15, Margin = new Thickness(0, 6, 0, 8) };

        private CheckBox Check(string t, bool value) =>
            new CheckBox { Content = t, IsChecked = value, Foreground = Fg, Margin = new Thickness(0, 4, 0, 2) };

        private static TextBlock Note(string t, Brush color = null, double indent = 22) =>
            new TextBlock { Text = t, Foreground = color ?? Dim, TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(indent, 0, 0, 8) };
    }
}
