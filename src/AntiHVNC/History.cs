using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace AntiHvnc
{
    /// <summary>
    /// The Alerts timeline on disk, so it survives restarts: logs\alerts.jsonl next to the text log, one JSON object per
    /// line: {"time":"2026-12-03T10:15:00.000+01:00","level":"Red","message":"..."}. When the file passes
    /// <see cref="MaxBytes"/> it becomes alerts.1.jsonl (one older file is kept). Lines that cannot be read are skipped.
    /// </summary>
    public static class AlertHistory
    {
        public const string FileName = "alerts.jsonl";
        public const long MaxBytes = 5 * 1024 * 1024;
        private static readonly object Lock = new object();

        [DataContract]
        private sealed class Line
        {
            [DataMember(Name = "time", Order = 1)] public string Time;
            [DataMember(Name = "level", Order = 2)] public string Level;
            [DataMember(Name = "message", Order = 3)] public string Message;
        }

        private static readonly DataContractJsonSerializer Ser = new DataContractJsonSerializer(typeof(Line));

        /// <summary>One line of the file for this event (no line break).</summary>
        public static string Format(EventItem e)
        {
            var l = new Line { Time = e.Time.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture), Level = e.Level, Message = e.Message ?? "" };
            using (var ms = new MemoryStream())
            {
                Ser.WriteObject(ms, l);
                return Encoding.UTF8.GetString(ms.ToArray());   // the serializer escapes line breaks, so it stays one line
            }
        }

        /// <summary>The event in one line of the file, or null when the line is damaged.</summary>
        public static EventItem Parse(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            try
            {
                Line l;
                using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(line))) l = (Line)Ser.ReadObject(ms);
                if (l == null || string.IsNullOrEmpty(l.Level) || l.Message == null) return null;
                if (!DateTimeOffset.TryParse(l.Time, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) return null;
                return new EventItem { Time = t.LocalDateTime, Level = l.Level, Message = l.Message };
            }
            catch (Exception) { return null; }
        }

        public static void Append(string logDir, EventItem e) => Append(logDir, e, MaxBytes);

        internal static void Append(string logDir, EventItem e, long maxBytes)
        {
            lock (Lock)
            {
                Directory.CreateDirectory(logDir);
                string f = Path.Combine(logDir, FileName);
                try
                {
                    var info = new FileInfo(f);
                    if (info.Exists && info.Length > maxBytes)
                    {
                        string old = Path.Combine(logDir, "alerts.1.jsonl");
                        File.Delete(old);
                        File.Move(f, old);
                    }
                }
                catch (Exception) { }   // rotation is best effort; appending still works
                File.AppendAllText(f, Format(e) + "\n", new UTF8Encoding(false));
            }
        }

        /// <summary>The newest <paramref name="max"/> events from the history files, oldest first.</summary>
        public static List<EventItem> Load(string logDir, int max)
        {
            var list = new List<EventItem>();
            lock (Lock)
            {
                // newest file first, read from its end: the window opens fast even with a full 5 MB file
                foreach (var name in new[] { FileName, "alerts.1.jsonl" })
                {
                    if (list.Count >= max) break;
                    string f = Path.Combine(logDir, name);
                    try
                    {
                        if (!File.Exists(f)) continue;
                        var lines = TailLines(f, TailBytes);
                        var events = lines.Select(Parse).Where(e => e != null).ToList();
                        list.InsertRange(0, events);
                    }
                    catch (Exception) { }
                }
            }
            return list.Count > max ? list.Skip(list.Count - max).ToList() : list;
        }

        /// <summary>How much of the end of each history file is read when the window opens.</summary>
        internal const int TailBytes = 1024 * 1024;

        /// <summary>The complete lines in the last <paramref name="bytes"/> of a file (a cut first line is dropped).</summary>
        internal static List<string> TailLines(string file, int bytes)
        {
            using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long start = Math.Max(0, fs.Length - bytes);
                fs.Seek(start, SeekOrigin.Begin);
                var buf = new byte[fs.Length - start];
                int read = 0;
                while (read < buf.Length) { int n = fs.Read(buf, read, buf.Length - read); if (n <= 0) break; read += n; }
                var lines = Encoding.UTF8.GetString(buf, 0, read).Split('\n').ToList();
                if (start > 0 && lines.Count > 0) lines.RemoveAt(0);
                return lines;
            }
        }
    }

    /// <summary>
    /// Optional copy of each alert in the Windows Event Log (Application log, source "HVNC Monitor"), for companies that
    /// collect alerts in their monitoring. Off by default. The event source is created only when the user turns this on
    /// in Settings (Administrator), and deleted again when they turn it off. Writing needs no Administrator once the
    /// source exists. This is the only place the monitor touches the Event Log.
    /// Event IDs: 1001 = SUSPICIOUS (Red, Error), 1002 = UNKNOWN (Orange, Warning), 1003 = other (Information).
    /// </summary>
    public static class EventLogOutput
    {
        public const string Source = "HVNC Monitor";
        private const string LogName = "Application";

        public static bool SourceExists()
        {
            try { return EventLog.SourceExists(Source); }
            catch (Exception) { return false; }   // non-administrators may not be allowed to search every log
        }

        /// <summary>Creates the event source. Needs Administrator. Returns null or an error text.</summary>
        public static string Enable()
        {
            try
            {
                if (!SourceExists()) EventLog.CreateEventSource(new EventSourceCreationData(Source, LogName));
                return null;
            }
            catch (Exception ex) { return "Could not register \"" + Source + "\" in the Windows Event Log (Administrator needed): " + ex.Message; }
        }

        /// <summary>Removes the event source again (events already written stay in the log). Returns null or an error text.</summary>
        public static string Disable()
        {
            try
            {
                if (SourceExists()) EventLog.DeleteEventSource(Source);
                return null;
            }
            catch (Exception ex) { return "Could not remove \"" + Source + "\" from the Windows Event Log (Administrator needed): " + ex.Message; }
        }

        public static int EventId(string level) => level == "Red" ? 1001 : level == "Orange" ? 1002 : 1003;

        public static EventLogEntryType EntryType(string level) =>
            level == "Red" ? EventLogEntryType.Error : level == "Orange" ? EventLogEntryType.Warning : EventLogEntryType.Information;

        /// <summary>
        /// Writes one alert; does nothing (and never throws) if the source is missing. The check matters: Windows'
        /// WriteEntry would silently register a missing source when the monitor runs as Administrator, and the source
        /// may only be registered from Settings.
        /// </summary>
        public static void Write(EventItem e)
        {
            try
            {
                if (!SourceExists()) return;
                string msg = e.LevelText + ": " + e.Message;
                if (msg.Length > 31000) msg = msg.Substring(0, 31000);   // Event Log message limit is about 31,839 characters
                EventLog.WriteEntry(Source, msg, EntryType(e.Level), EventId(e.Level));
            }
            catch (Exception) { }
        }
    }
}
