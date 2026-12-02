using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace AntiHvnc
{
    /// <summary>A program that has been uploading steadily (see <see cref="UploadMonitor.FindSteady"/>).</summary>
    public sealed class SteadyUpload
    {
        public double AverageBytesPerSecond;
        public double Seconds;
    }

    /// <summary>
    /// Measures how fast each program sends data over TCP, to spot the steady upload of a screen being streamed:
    /// HVNC must send the hidden desktop's picture to the attacker all the time.
    ///
    /// Uses Windows' per-connection byte counters (TCP extended statistics). Turning them on needs Administrator, so
    /// without it this monitor stays inactive (<see cref="Available"/> = false). IPv4 connections only; loopback
    /// (127.x) is ignored because an attacker is never on this PC itself.
    ///
    /// Turning the counters on is a small change to system state: they live in memory only and disappear when the
    /// connection closes. The connection itself is not altered. On <see cref="Dispose"/> the monitor turns off again
    /// the counters it turned on (never ones another tool, such as Resource Monitor, had already turned on).
    /// </summary>
    public sealed class UploadMonitor : IDisposable
    {
        /// <summary>Average upload that counts as "streaming a screen" (a low-quality desktop stream is a few hundred KB/s).</summary>
        public const double MinBytesPerSecond = 150 * 1024;
        /// <summary>How long it must last, without a pause, before it is reported.</summary>
        public static readonly TimeSpan SustainFor = TimeSpan.FromSeconds(20);
        private const int SampleMs = 2000;
        private const int RetryFailedAfterRounds = 15;   // ~30 s
        private static readonly TimeSpan Keep = TimeSpan.FromMinutes(2);

        private sealed class Conn
        {
            public Native.MIB_TCPROW Row;
            public int Pid;
            public ulong LastOut;
            public bool HasBaseline;
            public bool WeTurnedItOn;
        }

        private readonly object _lock = new object();
        private readonly Dictionary<string, Conn> _conns = new Dictionary<string, Conn>();
        private readonly Dictionary<string, int> _failed = new Dictionary<string, int>();   // key -> rounds left before retrying
        private readonly Dictionary<int, List<Tuple<DateTime, double>>> _samples = new Dictionary<int, List<Tuple<DateTime, double>>>();
        private readonly bool _countLoopback;
        private Thread _thread;
        private volatile bool _stop;
        private volatile bool _available;
        private DateTime _last = DateTime.MinValue;

        /// <param name="countLoopback">Testing only (the simulator streams over loopback): also measure 127.x connections.</param>
        public UploadMonitor(bool countLoopback = false) { _countLoopback = countLoopback; }

        /// <summary>True once Windows accepted turning the byte counters on (i.e. running as Administrator).</summary>
        public bool Available => _available;

        public void Start()
        {
            _thread = new Thread(() =>
            {
                while (!_stop)
                {
                    try { Sample(); } catch (Exception) { }
                    for (int i = 0; i < SampleMs / 100 && !_stop; i++) Thread.Sleep(100);
                }
            }) { IsBackground = true, Name = "HVNC upload monitor", Priority = ThreadPriority.BelowNormal };
            _thread.Start();
        }

        internal static bool IsLoopback(string address) =>
            address != null && (address.StartsWith("127.") || address == "0.0.0.0");

        private void Sample()
        {
            var now = DateTime.UtcNow;
            double dt = _last == DateTime.MinValue ? 0 : (now - _last).TotalSeconds;
            _last = now;
            var sentPerPid = new Dictionary<int, double>();
            var present = new HashSet<string>();

            foreach (var row in Native.GetTcpConnections())
            {
                if (row.State != "Established" || row.Raw4 == null || row.Pid <= 4) continue;
                if (!_countLoopback && IsLoopback(row.RemoteAddress)) continue;
                string key = row.Pid + "|" + row.LocalAddress + ":" + row.LocalPort + ">" + row.RemoteAddress + ":" + row.RemotePort;
                present.Add(key);
                if (!_conns.TryGetValue(key, out var c))
                {
                    if (_failed.TryGetValue(key, out int wait) && wait > 0) { _failed[key] = wait - 1; continue; }
                    c = new Conn { Row = row.Raw4.Value, Pid = row.Pid };
                    bool already = Native.IsByteCountingOn(c.Row) == true;
                    if (!already && !Native.SetByteCounting(c.Row, true))
                    {
                        _failed[key] = RetryFailedAfterRounds;   // not Administrator, or it just closed: don't retry every round
                        continue;
                    }
                    c.WeTurnedItOn = !already;
                    _available = true;
                    _conns[key] = c;
                    _failed.Remove(key);
                }
                var counts = Native.ReadByteCounts(c.Row);
                if (counts == null) continue;
                if (c.HasBaseline && dt > 0 && counts.Item1 >= c.LastOut)
                {
                    sentPerPid.TryGetValue(c.Pid, out double sum);
                    sentPerPid[c.Pid] = sum + (counts.Item1 - c.LastOut);
                }
                c.LastOut = counts.Item1;
                c.HasBaseline = true;
            }
            foreach (var gone in _conns.Keys.Where(k => !present.Contains(k)).ToList()) _conns.Remove(gone);
            foreach (var gone in _failed.Keys.Where(k => !present.Contains(k)).ToList()) _failed.Remove(gone);
            if (dt <= 0) return;

            lock (_lock)
            {
                // programs that sent nothing this round get a 0 sample, which breaks a "steady" run
                foreach (int pid in _samples.Keys.Union(sentPerPid.Keys).ToList())
                {
                    sentPerPid.TryGetValue(pid, out double bytes);
                    if (!_samples.TryGetValue(pid, out var list)) _samples[pid] = list = new List<Tuple<DateTime, double>>();
                    list.Add(Tuple.Create(now, bytes / dt));
                    list.RemoveAll(s => now - s.Item1 > Keep);
                    if (list.Count == 0 || list.All(s => s.Item2 <= 0)) _samples.Remove(pid);
                }
            }
        }

        /// <summary>The steady upload of one process right now, or null.</summary>
        public SteadyUpload GetSteady(int pid)
        {
            lock (_lock)
                return _samples.TryGetValue(pid, out var list) ? FindSteady(list, DateTime.UtcNow) : null;
        }

        /// <summary>
        /// Steady = the samples of the last <see cref="SustainFor"/> cover that whole time, none of them is below half
        /// the threshold (no pause), and together they average at least <see cref="MinBytesPerSecond"/>.
        /// Short bursts (sending a file, a page load) and slow background traffic do not qualify.
        /// </summary>
        public static SteadyUpload FindSteady(IList<Tuple<DateTime, double>> samples, DateTime now)
        {
            if (samples == null || samples.Count == 0) return null;
            var window = samples.Where(s => now - s.Item1 <= SustainFor + TimeSpan.FromMilliseconds(SampleMs)).ToList();
            if (window.Count < 3) return null;
            double span = (window[window.Count - 1].Item1 - window[0].Item1).TotalSeconds + SampleMs / 1000.0;
            if (span < SustainFor.TotalSeconds) return null;
            if (window.Any(s => s.Item2 < MinBytesPerSecond / 2)) return null;
            double avg = window.Average(s => s.Item2);
            if (avg < MinBytesPerSecond) return null;
            return new SteadyUpload { AverageBytesPerSecond = avg, Seconds = span };
        }

        public void Dispose()
        {
            _stop = true;
            try { _thread?.Join(5000); } catch (Exception) { }
            // undo what we did: turn off the counters this monitor turned on (connections that still exist)
            foreach (var c in _conns.Values.Where(c => c.WeTurnedItOn))
            {
                try { Native.SetByteCounting(c.Row, false); } catch (Exception) { }
            }
            _conns.Clear();
        }
    }
}
