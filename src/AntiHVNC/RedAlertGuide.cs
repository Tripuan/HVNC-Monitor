using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace AntiHvnc
{
    /// <summary>What a button in the guide does. The guide window only reports the choice; MainWindow carries it out.</summary>
    public enum GuideAction { OpenNetworkSettings, ExportReport, OpenLogs, EndProcess, OpenWindowsSecurity, CopyDetails, BlockNetwork }

    public sealed class GuideStep
    {
        public string Title, Text;
        public List<KeyValuePair<string, GuideAction>> Buttons = new List<KeyValuePair<string, GuideAction>>();

        public GuideStep Button(string label, GuideAction action)
        {
            Buttons.Add(new KeyValuePair<string, GuideAction>(label, action));
            return this;
        }
    }

    /// <summary>
    /// "I have a red alert": plain steps for what to do next. The content depends on what was found (a program, a
    /// connection, a hidden desktop, a driver, or nothing selected). Nothing here goes online or changes the system;
    /// every action is a button the user clicks, handled by the main window with its usual confirmations.
    /// </summary>
    public static class RedAlertSteps
    {
        public static string Headline(Item item)
        {
            if (item == null) return "The monitor found signs of suspicious activity on this PC.";
            string what;
            switch (item.Category)
            {
                case "Desktop": what = "A hidden desktop named '" + item.Process + "'"; break;
                case "Connection": what = item.Process + " (PID " + item.Pid + ") connected to " + (string.IsNullOrEmpty(item.Remote) ? "the network" : item.Remote); break;
                case "Driver": what = "The driver " + item.Process; break;
                default: what = item.Process + (item.Pid > 0 ? " (PID " + item.Pid + ")" : ""); break;
            }
            return what + ": " + (item.Summary ?? "marked as suspicious") + ".";
        }

        public static List<GuideStep> Build(Item item)
        {
            var steps = new List<GuideStep>
            {
                new GuideStep
                {
                    Title = "Stop using this PC for anything sensitive",
                    Text = "Don't sign in to your bank, email, shops or payment sites on this PC until this is sorted out. " +
                           "HVNC is used to act in your name inside sites where you are already signed in. " +
                           "On a work or school PC, tell your IT or security contact right away and let them handle it."
                },
                new GuideStep
                {
                    Title = "Cut the attacker off: disconnect from the internet",
                    Text = "Unplug the network cable or turn off Wi-Fi. The monitor keeps watching without internet."
                }.Button("Open network settings", GuideAction.OpenNetworkSettings),
                new GuideStep
                {
                    Title = "Keep the evidence",
                    Text = "Save a report before you change anything. It helps an expert, your bank or the police later. " +
                           "Don't restart or shut down the PC before this: a restart can remove the hidden desktop and other traces."
                }.Button("Export report", GuideAction.ExportReport).Button("Open logs folder", GuideAction.OpenLogs)
            };

            if (item != null && item.Category == "Desktop")
                steps.Add(new GuideStep
                {
                    Title = "Stop the programs on the hidden desktop",
                    Text = "The details list the programs that have windows on '" + item.Process + "'. End each of them: " +
                           "Programs tab → select it → End process. Ending them only stops them for now; the files stay on disk."
                });
            else if (item != null && item.Category == "Driver")
                steps.Add(new GuideStep
                {
                    Title = "Find what installed the driver",
                    Text = "A driver cannot be ended like a program. Note its name (" + item.Process + "), then uninstall the program that " +
                           "installed it, or let the antivirus scan in the next step remove it."
                }.Button("Copy details", GuideAction.CopyDetails));
            else if (item != null && item.Category == "Startup")
                steps.Add(new GuideStep
                {
                    Title = "Stop it from starting again",
                    Text = "This entry (" + item.Location + ", '" + item.Process + "') starts " + System.IO.Path.GetFileName(item.Path ?? "") +
                           " automatically. Keep the report first, then let the antivirus scan in the next step remove it. " +
                           "If you remove the entry yourself (Task Manager → Startup apps, or Task Scheduler), the file stays on disk."
                }.Button("Copy details", GuideAction.CopyDetails));
            else if (item != null && item.Pid > 4)
                steps.Add(new GuideStep
                {
                    Title = "Stop the program",
                    Text = "End " + item.Process + " (PID " + item.Pid + "). This only stops it for now: the file stays on disk " +
                           "and may start again after a restart, so continue with the scan below."
                }.Button("End this program", GuideAction.EndProcess).Button("Block its network", GuideAction.BlockNetwork)
                 .Button("Copy details", GuideAction.CopyDetails));

            steps.Add(new GuideStep
            {
                Title = "Scan the PC",
                Text = "In Windows Security run a Full scan, then the \"Microsoft Defender Offline scan\": it restarts the PC and " +
                       "checks it before Windows starts, which finds malware that hides while Windows runs. While offline, Defender " +
                       "can't update itself; scanning with slightly older definitions is still better than reconnecting now."
            }.Button("Open Windows Security", GuideAction.OpenWindowsSecurity));

            steps.Add(new GuideStep
            {
                Title = "From ANOTHER device: secure your accounts",
                Text = "Using your phone or another computer (not this PC): change your email password first, then banking and " +
                       "other important accounts; sign out of all other sessions; turn on two-step verification. Call your bank: " +
                       "ask them to check recent payments and block your cards if needed."
            });

            steps.Add(new GuideStep
            {
                Title = "If it comes back, or you are not sure",
                Text = "Ask a professional for help. After a confirmed HVNC infection the surest fix is to reinstall Windows: " +
                       "back up only your documents and photos (not programs or scripts), scan the backup, then reinstall."
            });
            return steps;
        }
    }

    /// <summary>Window that shows <see cref="RedAlertSteps"/> with their buttons.</summary>
    internal sealed class RedAlertGuideWindow : Window
    {
        private static readonly Brush Bg = new SolidColorBrush(Color.FromRgb(0x0D, 0x11, 0x17));
        private static readonly Brush Card = new SolidColorBrush(Color.FromRgb(0x16, 0x1B, 0x22));
        private static readonly Brush Fg = new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3));
        private static readonly Brush Dim = new SolidColorBrush(Color.FromRgb(0xB1, 0xBA, 0xC4));
        private static readonly Brush Red = new SolidColorBrush(Color.FromRgb(0xF8, 0x51, 0x49));

        public RedAlertGuideWindow(Item item, Action<GuideAction, Item> run)
        {
            Title = "HVNC Monitor - What to do now";
            Width = 640; Height = 760; MinHeight = 400;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = Bg; Foreground = Fg; FontSize = 13;

            var panel = new StackPanel { Margin = new Thickness(20, 16, 20, 16) };
            panel.Children.Add(new TextBlock { Text = "What to do now", FontSize = 20, FontWeight = FontWeights.Bold });
            panel.Children.Add(new TextBlock
            {
                Text = RedAlertSteps.Headline(item), Foreground = Red, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 4)
            });
            panel.Children.Add(new TextBlock
            {
                Text = "Go through these steps in order. A red finding is a strong sign, not proof - but treat it as real until you know otherwise.",
                Foreground = Dim, TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 0, 0, 10)
            });

            int n = 1;
            foreach (var step in RedAlertSteps.Build(item))
            {
                var box = new StackPanel();
                box.Children.Add(new TextBlock { Text = n++ + ". " + step.Title, FontWeight = FontWeights.SemiBold, FontSize = 14, TextWrapping = TextWrapping.Wrap });
                box.Children.Add(new TextBlock { Text = step.Text, Foreground = Dim, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) });
                if (step.Buttons.Count > 0)
                {
                    var row = new WrapPanel { Margin = new Thickness(-6, 4, 0, 0) };
                    foreach (var b in step.Buttons)
                    {
                        var action = b.Value;
                        var btn = new Button { Content = b.Key, Padding = new Thickness(10, 3, 10, 3), Margin = new Thickness(6, 4, 0, 0) };
                        btn.Click += (s, e) => run(action, item);
                        row.Children.Add(btn);
                    }
                    box.Children.Add(row);
                }
                panel.Children.Add(new Border
                {
                    Background = Card, CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 10, 12, 10),
                    Margin = new Thickness(0, 0, 0, 8), Child = box
                });
            }

            var close = new Button { Content = "Close", MinWidth = 90, Padding = new Thickness(10, 4, 10, 4), HorizontalAlignment = HorizontalAlignment.Right, IsCancel = true, Margin = new Thickness(0, 6, 0, 0) };
            close.Click += (s, e) => Close();
            panel.Children.Add(close);
            Content = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = panel };
        }
    }
}
