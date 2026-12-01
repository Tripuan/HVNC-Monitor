using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AntiHvnc
{
    /// <summary>
    /// Notification-area (tray) icon: shows the current colour, a right-click menu, and Windows notifications.
    /// Uses Windows Forms' NotifyIcon, which is part of .NET Framework (no extra packages).
    /// </summary>
    internal sealed class TrayIcon : IDisposable
    {
        private readonly NotifyIcon _icon;
        private readonly Dictionary<string, Icon> _icons = new Dictionary<string, Icon>();
        private readonly ToolStripMenuItem _pauseItem;
        private string _level;

        public event Action OpenRequested, ScanRequested, PauseRequested, SettingsRequested, ExitRequested, NotificationClicked;

        public TrayIcon(Icon appIcon)
        {
            foreach (var kv in new Dictionary<string, Color>
                     {
                         ["Green"] = Color.FromArgb(0x3F, 0xB9, 0x50), ["Orange"] = Color.FromArgb(0xE3, 0xA3, 0x3B),
                         ["Red"] = Color.FromArgb(0xF8, 0x51, 0x49), ["Gray"] = Color.FromArgb(0x8B, 0x94, 0x9E)
                     })
                _icons[kv.Key] = WithDot(appIcon, kv.Value);

            var menu = new ContextMenuStrip();
            var open = new ToolStripMenuItem("Open HVNC Monitor", null, (s, e) => OpenRequested?.Invoke()) { Font = new Font(SystemFonts.MenuFont, FontStyle.Bold) };
            menu.Items.Add(open);
            menu.Items.Add(new ToolStripMenuItem("Scan now", null, (s, e) => ScanRequested?.Invoke()));
            _pauseItem = new ToolStripMenuItem("Pause monitoring", null, (s, e) => PauseRequested?.Invoke());
            menu.Items.Add(_pauseItem);
            menu.Items.Add(new ToolStripMenuItem("Settings...", null, (s, e) => SettingsRequested?.Invoke()));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(new ToolStripMenuItem("Exit (stop monitoring)", null, (s, e) => ExitRequested?.Invoke()));

            _icon = new NotifyIcon { Icon = _icons["Gray"], Text = "HVNC Monitor - starting", ContextMenuStrip = menu, Visible = true };
            _icon.DoubleClick += (s, e) => OpenRequested?.Invoke();
            _icon.MouseClick += (s, e) => { if (e.Button == MouseButtons.Left) OpenRequested?.Invoke(); };
            _icon.BalloonTipClicked += (s, e) => NotificationClicked?.Invoke();
        }

        /// <summary>Icon colour (Green / Orange / Red / Gray) and hover text.</summary>
        public void SetStatus(string level, string text)
        {
            if (level == null || !_icons.ContainsKey(level)) level = "Gray";
            if (level != _level) { _icon.Icon = _icons[level]; _level = level; }
            _icon.Text = Clip("HVNC Monitor - " + text, 63);   // Windows limit for the hover text
        }

        public void SetPaused(bool paused) => _pauseItem.Text = paused ? "Resume monitoring" : "Pause monitoring";

        /// <summary>Shows a Windows notification. Red uses the error style, everything else the warning / info style.</summary>
        public void Notify(string level, string title, string text)
        {
            var kind = level == "Red" ? ToolTipIcon.Error : level == "Orange" ? ToolTipIcon.Warning : ToolTipIcon.Info;
            _icon.ShowBalloonTip(10000, Clip(title, 63), Clip(string.IsNullOrEmpty(text) ? " " : text, 255), kind);
        }

        private static string Clip(string s, int max) => s.Length <= max ? s : s.Substring(0, max - 3) + "...";

        /// <summary>The app icon with a coloured status dot in the lower right corner.</summary>
        private static Icon WithDot(Icon appIcon, Color color)
        {
            const int size = 32;
            using (var bmp = new Bitmap(size, size))
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (var big = new Icon(appIcon, size, size)) g.DrawIcon(big, new Rectangle(0, 0, size, size));
                    var dot = new Rectangle(size - 15, size - 15, 14, 14);
                    using (var b = new SolidBrush(color)) g.FillEllipse(b, dot);
                    using (var p = new Pen(Color.White, 2f)) g.DrawEllipse(p, dot);
                }
                IntPtr h = bmp.GetHicon();
                try
                {
                    using (var tmp = Icon.FromHandle(h)) return (Icon)tmp.Clone();   // the clone owns its own copy
                }
                finally { DestroyIcon(h); }
            }
        }

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public void Dispose()
        {
            _icon.Visible = false;
            _icon.ContextMenuStrip?.Dispose();
            _icon.Dispose();
            foreach (var i in _icons.Values) i.Dispose();
            _icons.Clear();
        }
    }
}
