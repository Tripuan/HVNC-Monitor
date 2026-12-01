using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Threading;

namespace AntiHvnc
{
    /// <summary>One process the watcher saw start (or, at the very first poll, already running).</summary>
    public sealed class ProcessStart
    {
        public int Pid, ParentPid;
        public string Name, Path, CommandLine;
        /// <summary>FILETIME of the process start; 0 when it could not be read (protected, or already gone).</summary>
        public long Created;
        public DateTime SeenUtc;
        /// <summary>When the watcher noticed it had exited; null while it runs.</summary>
        public DateTime? GoneUtc;
        /// <summary>True for processes that were already running when watching began.</summary>
        public bool Initial;
        internal bool Reported;
    }

    /// <summary>
    /// Remembers which process started which, for about 30 minutes, so that the checks still know the parent after it
    /// has exited, and so that programs that live for less than one scan interval are not missed.
    ///
    /// Two sources: a light process-list poll every 250 ms (works without Administrator) and, when running as
    /// Administrator, Windows' process-start events (Win32_ProcessStartTrace), which catch even very short processes.
    /// Read-only and offline: it only lists processes and reads their path and command line.
    /// </summary>
    public sealed class ProcessStartWatcher : IDisposable
    {
        public static readonly TimeSpan Keep = TimeSpan.FromMinutes(30);
        private const int MaxRecords = 5000;
        private const int PollMs = 250;

        private readonly object _lock = new object();
        private readonly List<ProcessStart> _records = new List<ProcessStart>();
        private readonly Dictionary<int, ProcessStart> _alive = new Dictionary<int, ProcessStart>();
        private Thread _thread;
        private volatile bool _stop;
        private ManagementEventWatcher _trace;

        /// <summary>True when Windows' process-start events are being received (needs Administrator).</summary>
        public bool UsingStartEvents { get; private set; }

        public void Start(bool tryStartEvents)
        {
            Poll(initial: true);
            if (tryStartEvents) StartTrace();
            _thread = new Thread(() =>
            {
                while (!_stop)
                {
                    Thread.Sleep(PollMs);
                    try { Poll(initial: false); } catch (Exception) { }
                }
            }) { IsBackground = true, Name = "HVNC process-start watcher", Priority = ThreadPriority.BelowNormal };
            _thread.Start();
        }

        private void StartTrace()
        {
            try
            {
                _trace = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ParentProcessID, ProcessName FROM Win32_ProcessStartTrace"));
                _trace.EventArrived += (s, e) =>
                {
                    try
                    {
                        var ev = e.NewEvent;
                        int pid = Convert.ToInt32(ev["ProcessID"]);
                        int ppid = Convert.ToInt32(ev["ParentProcessID"]);
                        string name = ev["ProcessName"] as string;
                        lock (_lock) { if (_alive.ContainsKey(pid)) return; }
                        Add(new Native.RawProcess { Pid = pid, ParentPid = ppid, Name = name }, initial: false);
                    }
                    catch (Exception) { }
                };
                _trace.Start();
                UsingStartEvents = true;
            }
            catch (Exception)
            {
                // not Administrator, or WMI unavailable: the 250 ms poll still runs
                try { _trace?.Dispose(); } catch (Exception) { }
                _trace = null;
            }
        }

        private void Poll(bool initial)
        {
            var now = Native.ListProcesses();
            var pids = new HashSet<int>(now.Select(p => p.Pid));
            List<Native.RawProcess> fresh;
            lock (_lock)
            {
                var t = DateTime.UtcNow;
                // same PID, different program: the old one exited and the number was reused between two polls
                foreach (var p in now)
                    if (_alive.TryGetValue(p.Pid, out var cur) && !string.Equals(cur.Name, p.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        cur.GoneUtc = t;
                        _alive.Remove(p.Pid);
                    }
                fresh = now.Where(p => !_alive.ContainsKey(p.Pid)).ToList();
                foreach (var gone in _alive.Where(kv => !pids.Contains(kv.Key)).Select(kv => kv.Value).ToList())
                {
                    gone.GoneUtc = t;
                    _alive.Remove(gone.Pid);
                }
            }
            foreach (var p in fresh) Add(p, initial);
            if (!initial) Prune();
        }

        private void Add(Native.RawProcess p, bool initial)
        {
            Native.FillDetails(p);   // outside the lock: it opens the process
            var rec = new ProcessStart
            {
                Pid = p.Pid, ParentPid = p.ParentPid, Name = p.Name, Path = p.Path, CommandLine = p.CommandLine,
                Created = p.Created, SeenUtc = DateTime.UtcNow, Initial = initial
            };
            lock (_lock)
            {
                // a PID seen again with a different start time is a new process that reused the number
                if (_alive.TryGetValue(rec.Pid, out var old))
                {
                    if (old.Created == rec.Created || rec.Created == 0) return;
                    old.GoneUtc = rec.SeenUtc;
                }
                _alive[rec.Pid] = rec;
                _records.Add(rec);
            }
        }

        private void Prune()
        {
            var cutoff = DateTime.UtcNow - Keep;
            lock (_lock)
            {
                _records.RemoveAll(r => r.GoneUtc.HasValue && r.GoneUtc.Value < cutoff);
                if (_records.Count > MaxRecords) _records.RemoveRange(0, _records.Count - MaxRecords);
            }
        }

        /// <summary>
        /// The process that had PID <paramref name="ppid"/> when a child started at <paramref name="childCreated"/>
        /// (FILETIME): the most recent one with that PID that started no later than the child. Null if unknown.
        /// </summary>
        public ProcessStart FindParent(int ppid, long childCreated)
        {
            lock (_lock) return FindParent(_records, ppid, childCreated);
        }

        internal static ProcessStart FindParent(IEnumerable<ProcessStart> records, int ppid, long childCreated)
        {
            ProcessStart best = null;
            foreach (var r in records)
            {
                if (r.Pid != ppid) continue;
                if (childCreated > 0 && r.Created > 0 && r.Created > childCreated) continue;   // started after the child: not its parent
                if (best == null || r.Created > best.Created || (r.Created == best.Created && r.SeenUtc > best.SeenUtc)) best = r;
            }
            return best;
        }

        /// <summary>Processes the watcher saw start and exit that have not been handed out yet (each one only once).</summary>
        public List<ProcessStart> TakeExited()
        {
            lock (_lock)
            {
                var list = _records.Where(r => !r.Reported && !r.Initial && r.GoneUtc.HasValue).ToList();
                foreach (var r in list) r.Reported = true;
                return list;
            }
        }

        /// <summary>Children of <paramref name="parent"/> that the watcher saw (for parent → child chains).</summary>
        public List<ProcessStart> ChildrenOf(ProcessStart parent)
        {
            lock (_lock)
                return _records.Where(r => r.ParentPid == parent.Pid && r != parent &&
                                           (parent.Created == 0 || r.Created == 0 || r.Created >= parent.Created)).ToList();
        }

        /// <summary>For tests: add a record directly.</summary>
        internal void AddForTest(ProcessStart r) { lock (_lock) { _records.Add(r); if (!r.GoneUtc.HasValue) _alive[r.Pid] = r; } }

        public void Dispose()
        {
            _stop = true;
            try { _trace?.Stop(); } catch (Exception) { }
            try { _trace?.Dispose(); } catch (Exception) { }
            _trace = null;
        }
    }
}
