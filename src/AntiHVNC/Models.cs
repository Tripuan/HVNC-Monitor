using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Text;

namespace AntiHvnc
{
    /// <summary>One row in the Network, Programs or Desktops grid.</summary>
    public sealed class Item
    {
        public string Key { get; set; }
        public string Category { get; set; }
        public string Level { get; set; }
        public int Pid { get; set; }
        public string Process { get; set; }
        public string Path { get; set; }
        public string Signer { get; set; }
        public string Parent { get; set; }
        public string CommandLine { get; set; }
        public string Direction { get; set; }
        public string Local { get; set; }
        public string Remote { get; set; }
        public string RemoteHost { get; set; }
        public int Port { get; set; }
        public string Service { get; set; }
        public string Kind { get; set; }
        public string State { get; set; }
        public string Desktop { get; set; }
        /// <summary>Startup entries: where Windows starts it from (Run key, Startup folder, scheduled task, service).</summary>
        public string Location { get; set; }
        public string Summary { get; set; }
        public string Reasons { get; set; }
        public int Count { get; set; }
        /// <summary>Set when the remote end is on the threat-data list (known attacker server).</summary>
        public string Threat { get; set; }
        public string ThreatLevel { get; set; }

        public string CountText => Count > 1 ? "x" + Count : "";
        public int LevelRank => Rank(Level);
        public string LevelText => Text(Level);
        public string PidText => Pid > 0 ? Pid.ToString() : "";

        public string ServiceText
        {
            get
            {
                if (Port <= 0) return Service ?? "";
                return string.IsNullOrEmpty(Service) ? Port.ToString() : Port + "  " + Service;
            }
        }

        public string Stamp =>
            Level + "|" + Summary + "|" + Reasons + "|" + RemoteHost + "|" + Signer + "|" + Desktop + "|" + Process + "|" + Path + "|" + Count;

        public string Details
        {
            get
            {
                var sb = new StringBuilder();
                Add(sb, "Status", LevelText);
                Add(sb, "Type", Category);
                Add(sb, Category == "Startup" ? "Entry" : "Process", Process);
                Add(sb, "Starts from", Location);
                if (Pid > 0) Add(sb, "PID", Pid.ToString());
                Add(sb, "Path", Path);
                Add(sb, "Signed by", Signer);
                Add(sb, "Parent", Parent);
                Add(sb, "Direction", Direction);
                Add(sb, "Service", ServiceText);
                Add(sb, "Local", Local);
                Add(sb, "Remote", Remote);
                if (Count > 1) Add(sb, "Connections", Count + " identical connections (shown as one row)");
                Add(sb, "Remote host", RemoteHost);
                Add(sb, "State", State);
                Add(sb, "Desktop", Desktop);
                if (!string.IsNullOrEmpty(Reasons)) { sb.AppendLine(); sb.AppendLine("Why this colour:"); sb.AppendLine(Reasons); }
                if (!string.IsNullOrEmpty(CommandLine)) { sb.AppendLine(); sb.AppendLine("Command line:"); sb.AppendLine(CommandLine); }
                return sb.ToString();
            }
        }

        private static void Add(StringBuilder sb, string k, string v)
        {
            if (!string.IsNullOrEmpty(v)) sb.AppendLine((k + ":").PadRight(13) + v);
        }

        public static int Rank(string level)
        {
            switch (level) { case "Red": return 0; case "Orange": return 1; case "Gray": return 2; default: return 3; }
        }

        public static string Text(string level)
        {
            switch (level) { case "Red": return "SUSPICIOUS"; case "Orange": return "UNKNOWN"; case "Gray": return "UNVERIFIED"; default: return "TRUSTED"; }
        }
    }

    /// <summary>One line in the Alerts timeline.</summary>
    public sealed class EventItem
    {
        public DateTime Time { get; set; }
        public string Level { get; set; }
        public string Message { get; set; }
        /// <summary>Time of day for today's alerts; with the date for older ones (the timeline keeps earlier runs).</summary>
        public string TimeText => Time.Date == DateTime.Today ? Time.ToString("HH:mm:ss") : Time.ToString("dd MMM HH:mm");
        public string LevelText
        {
            get
            {
                switch (Level) { case "Red": return "SUSPICIOUS"; case "Orange": return "UNKNOWN"; case "Green": return "OK"; default: return "INFO"; }
            }
        }
    }

    /// <summary>Result of one scan, handed from the scanner thread to the window.</summary>
    public sealed class Snapshot
    {
        public DateTime Time;
        public double ScanMs;
        public bool IsAdmin;
        public bool First;
        public List<Item> Connections = new List<Item>();
        public List<Item> Processes = new List<Item>();
        public List<Item> Desktops = new List<Item>();
        /// <summary>Programs that start automatically (Run keys, Startup folders, scheduled tasks, services).</summary>
        public List<Item> Startup = new List<Item>();
        public List<EventItem> Events = new List<EventItem>();
        public int ProcRed, ProcOrange, ProcGreen, ProcGray;
        public int StartupRed, StartupOrange;
        public int ConnRed, ConnOrange, ConnGreen, ConnGray;
        public int HiddenDesktops, RemoteAccess, RemoteRed, Web443, Web443Trusted, Web443Red, Web443Orange;
        /// <summary>Connections whose remote end is a known attacker server (threat data).</summary>
        public int KnownC2;
        /// <summary>Programs, DLL hosts or drivers whose file is on the threat-data list (MalwareBazaar / LOLDrivers).</summary>
        public int KnownBadFiles;
        public string Health, Headline, Subline;
        public string IntelStatus;
    }

    internal static class UiSync
    {
        /// <summary>Update the collection in place so the grid keeps its scroll position and selection.</summary>
        public static void Sync(ObservableCollection<Item> target, IList<Item> source)
        {
            var keys = new HashSet<string>();
            foreach (var s in source) keys.Add(s.Key);
            for (int i = target.Count - 1; i >= 0; i--)
                if (!keys.Contains(target[i].Key)) target.RemoveAt(i);
            var idx = new Dictionary<string, int>();
            for (int i = 0; i < target.Count; i++) idx[target[i].Key] = i;
            foreach (var s in source)
            {
                if (idx.TryGetValue(s.Key, out int j)) { if (target[j].Stamp != s.Stamp) target[j] = s; }
                else { target.Add(s); idx[s.Key] = target.Count - 1; }
            }
        }

        public static void Prepend(ObservableCollection<EventItem> target, IList<EventItem> source, int max)
        {
            for (int i = 0; i < source.Count; i++) target.Insert(0, source[i]);
            while (target.Count > max) target.RemoveAt(target.Count - 1);
        }

        public static Item Find(ObservableCollection<Item> c, string key)
        {
            foreach (var i in c) if (i.Key == key) return i;
            return null;
        }
    }
}
