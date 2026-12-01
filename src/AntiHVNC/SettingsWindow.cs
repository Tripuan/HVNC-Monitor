using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AntiHvnc
{
    /// <summary>Small settings dialog: start with Windows, notifications, keep running in the tray.</summary>
    internal sealed class SettingsWindow : Window
    {
        private readonly AppSettings _settings;
        private readonly string _baseDir, _exePath;
        private readonly bool _isAdmin;
        private readonly CheckBox _start, _red, _orange, _tray;
        private readonly TextBlock _startNote;
        private readonly bool _startWas;

        private static readonly Brush Bg = new SolidColorBrush(Color.FromRgb(0x0D, 0x11, 0x17));
        private static readonly Brush Fg = new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3));
        private static readonly Brush Dim = new SolidColorBrush(Color.FromRgb(0x8B, 0x94, 0x9E));
        private static readonly Brush Warn = new SolidColorBrush(Color.FromRgb(0xE3, 0xA3, 0x3B));

        public SettingsWindow(AppSettings settings, string baseDir, string exePath, bool isAdmin)
        {
            _settings = settings; _baseDir = baseDir; _exePath = exePath; _isAdmin = isAdmin;
            Title = "HVNC Monitor - Settings";
            Width = 520; SizeToContent = SizeToContent.Height; ResizeMode = ResizeMode.NoResize;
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

            panel.Children.Add(Heading("Notifications"));
            _red = Check("Notify me about new SUSPICIOUS (red) findings", settings.NotifyRed);
            _orange = Check("Also notify me about new UNKNOWN (orange) programs", settings.NotifyOrange);
            panel.Children.Add(_red);
            panel.Children.Add(_orange);

            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 18, 0, 0) };
            var save = new Button { Content = "Save", MinWidth = 90, Padding = new Thickness(10, 4, 10, 4), IsDefault = true };
            var cancel = new Button { Content = "Cancel", MinWidth = 90, Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(8, 0, 0, 0), IsCancel = true };
            save.Click += (s, e) => Save();
            buttons.Children.Add(save);
            buttons.Children.Add(cancel);
            panel.Children.Add(buttons);
            Content = panel;
        }

        private void Save()
        {
            _settings.KeepRunningInTray = _tray.IsChecked == true;
            _settings.NotifyRed = _red.IsChecked == true;
            _settings.NotifyOrange = _orange.IsChecked == true;
            try { _settings.Save(_baseDir); }
            catch (Exception ex) { MessageBox.Show(this, "Could not save the settings:\n" + ex.Message, Title); return; }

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
                    if (want) StartupTask.Register(_exePath);          // also re-points a task made for another copy
                    else if (_startWas || StartupTask.RegisteredCommand() != null) StartupTask.Unregister();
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

        private static TextBlock Note(string t, Brush color = null) =>
            new TextBlock { Text = t, Foreground = color ?? Dim, TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(22, 0, 0, 8) };
    }
}
