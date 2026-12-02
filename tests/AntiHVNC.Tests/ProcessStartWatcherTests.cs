using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using Xunit;

namespace AntiHvnc.Tests
{
    public class ProcessStartHistoryTests
    {
        private static ProcessStart Rec(int pid, long created, string name = "x.exe", int ppid = 1) =>
            new ProcessStart { Pid = pid, ParentPid = ppid, Created = created, Name = name, SeenUtc = DateTime.UtcNow };

        [Fact]
        public void ParentIsTheLatestProcessWithThatPidThatStartedBeforeTheChild()
        {
            var records = new List<ProcessStart>
            {
                Rec(100, 1000, "old.exe"),        // earlier owner of PID 100
                Rec(100, 5000, "loader.exe"),     // the real parent
                Rec(100, 9000, "later.exe")       // reused the PID after the child started
            };
            Assert.Equal("loader.exe", ProcessStartWatcher.FindParent(records, 100, 6000).Name);
            Assert.Equal("old.exe", ProcessStartWatcher.FindParent(records, 100, 2000).Name);
            Assert.Null(ProcessStartWatcher.FindParent(records, 100, 500));
            Assert.Null(ProcessStartWatcher.FindParent(records, 999, 6000));
        }

        [Fact]
        public void UnknownStartTimeMatchesOnlyIfItWasAroundWhenTheChildStarted()
        {
            var now = DateTime.UtcNow;
            long childNow = now.ToFileTimeUtc();
            var around = Rec(7, 0, "protected.exe");                                   // seen just now, still running
            Assert.Equal("protected.exe", ProcessStartWatcher.FindParent(new[] { around }, 7, childNow).Name);
            Assert.Equal("protected.exe", ProcessStartWatcher.FindParent(new[] { around }, 7, 0).Name);   // child time unknown too

            var oldOwner = Rec(7, 0, "old.exe");                                         // had PID 7 long before, then exited
            oldOwner.SeenUtc = now.AddMinutes(-20); oldOwner.GoneUtc = now.AddMinutes(-19);
            Assert.Null(ProcessStartWatcher.FindParent(new[] { oldOwner }, 7, childNow));

            var later = Rec(7, 0, "later.exe");                                          // first seen after the child started
            later.SeenUtc = now.AddMinutes(5);
            Assert.Null(ProcessStartWatcher.FindParent(new[] { later }, 7, childNow));
        }

        [Fact]
        public void ExitedProcessesAreHandedOutOnceAndChildrenAreLinked()
        {
            var w = new ProcessStartWatcher();
            var loader = Rec(10, 100, "loader.exe");
            loader.GoneUtc = DateTime.UtcNow;
            var child = Rec(11, 200, "msedge.exe", ppid: 10);
            var initial = Rec(12, 50, "already-running.exe");
            initial.Initial = true; initial.GoneUtc = DateTime.UtcNow;
            w.AddForTest(loader); w.AddForTest(child); w.AddForTest(initial);

            var first = w.TakeExited();
            Assert.Single(first);
            Assert.Equal("loader.exe", first[0].Name);       // running and pre-existing processes are not "short-lived"
            Assert.Empty(w.TakeExited());                     // only once
            Assert.Equal("msedge.exe", w.ChildrenOf(loader).Single().Name);
        }
    }

    public class ExitedParentSeverityTests
    {
        private static readonly TimeSpan Quick = TimeSpan.FromSeconds(0.6), Long = TimeSpan.FromMinutes(2);

        // signedAtStart (null = not checked), file still exists, signed now, lifetime (s, -1 = unknown), in user folder -> expected
        [Theory]
        [InlineData("false", true, false, 0.6, true, "Red")]       // unsigned loader from Temp that ran 0.6 s: the HVNC pattern
        [InlineData("null", false, false, 0.6, true, "Red")]       // ...and deleted itself before it could be checked
        [InlineData("false", true, false, 120, true, "Orange")]    // unsigned setup that opened the browser after 2 minutes
        [InlineData("null", false, false, 120, true, "Orange")]    // self-deleting installer (Inno / NSIS) at the end of setup
        [InlineData("false", true, false, 0.6, false, "Orange")]   // quick, but not from a user folder
        [InlineData("false", true, false, -1, true, "Orange")]     // lifetime unknown
        [InlineData("true", false, false, 0.6, true, "none")]      // signed while it existed: fine even though deleted now
        [InlineData("null", true, true, 0.6, true, "none")]        // still there and signed
        public void OnlyLoaderLikeParentsAreRed(string signedAtStart, bool fileExists, bool signedNow, double lifetimeSecs, bool inUserFolder, string expected)
        {
            bool? signed = signedAtStart == "null" ? (bool?)null : bool.Parse(signedAtStart);
            TimeSpan? life = lifetimeSecs < 0 ? (TimeSpan?)null : TimeSpan.FromSeconds(lifetimeSecs);
            var r = Engine.ExitedParentReason("msedge.exe", @"C:\Users\u\AppData\Local\Temp\x.exe", signed, fileExists, signedNow, life, inUserFolder);
            Assert.Equal(expected, r?.Item1 ?? "none");
        }
    }

    /// Real processes: the watcher must notice a child that starts and exits between two scans.
    public class ProcessStartWatcherLiveTests
    {
        private static string Ping() => Path.Combine(Environment.SystemDirectory, "PING.EXE");

        /// Polls instead of sleeping a fixed time, so a slow CI machine does not make the test flaky.
        private static T WaitFor<T>(Func<T> get, TimeSpan timeout) where T : class
        {
            var until = DateTime.UtcNow + timeout;
            while (true)
            {
                var v = get();
                if (v != null || DateTime.UtcNow > until) return v;
                Thread.Sleep(200);
            }
        }

        [Fact]
        public void ShortChildProcessIsRecordedWithPathParentAndExit()
        {
            using (var w = new ProcessStartWatcher())
            {
                w.Start(tryStartEvents: false);
                int child;
                using (var p = Process.Start(new ProcessStartInfo(Ping(), "-n 2 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
                {
                    child = p.Id;
                    p.WaitForExit(10000);
                }
                var seen = new List<ProcessStart>();
                var rec = WaitFor(() => { seen.AddRange(w.TakeExited()); return seen.FirstOrDefault(r => r.Pid == child); }, TimeSpan.FromSeconds(5));
                Assert.NotNull(rec);
                Assert.Equal(Process.GetCurrentProcess().Id, rec.ParentPid);
                Assert.Equal(Ping(), rec.Path, StringComparer.OrdinalIgnoreCase);
                Assert.NotNull(rec.GoneUtc);
                Assert.True(rec.Created > 0);
            }
        }

        [Fact]
        public void SignatureCheckRunsInTheBackgroundAndIsRecorded()
        {
            int checks = 0;
            using (var w = new ProcessStartWatcher(path => { Interlocked.Increment(ref checks); Thread.Sleep(300); return false; }))
            {
                w.Start(tryStartEvents: false);
                int child;
                using (var p = Process.Start(new ProcessStartInfo(Ping(), "-n 2 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
                {
                    child = p.Id;
                    p.WaitForExit(10000);
                }
                var seen = new List<ProcessStart>();
                // the slow (300 ms) check must not stop the poll from seeing the exit, and its result lands on the record
                var rec = WaitFor(() => { seen.AddRange(w.TakeExited()); return seen.FirstOrDefault(r => r.Pid == child && r.SignedAtStart.HasValue); },
                                  TimeSpan.FromSeconds(10));
                Assert.NotNull(rec);
                Assert.False(rec.SignedAtStart.Value);
                Assert.True(checks >= 1);
            }
        }

        [Fact]
        public void EngineReportsAShortLivedUnsignedProgramInTheTimeline()
        {
            var dir = TestDirs.New();
            var engine = new Engine(dir);
            try
            {
                // an unsigned program in a user folder: a copy of the (unsigned) monitor itself, run for one quick report
                string exe = Path.Combine(dir, "quick-unsigned.exe");
                File.Copy(typeof(Engine).Assembly.Location, exe);
                engine.StartProcessWatch();
                engine.Scan();                                   // baseline: the child does not exist yet

                using (var p = Process.Start(new ProcessStartInfo(exe, "--report \"" + Path.Combine(dir, "r.csv") + "\"")
                       { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir }))
                    p.WaitForExit(60000);

                var ev = WaitFor(() => engine.Scan().Events.FirstOrDefault(e => e.Message.Contains("Short-lived program ran: quick-unsigned.exe")),
                                 TimeSpan.FromSeconds(15));
                Assert.NotNull(ev);
                Assert.Equal("Gray", ev.Level);                  // information, not an alarm on its own
                Assert.Contains("not signed", ev.Message);
                Assert.Contains("started by", ev.Message);
            }
            finally { engine.StopProcessWatch(); TestDirs.Delete(dir); }
        }

        [Fact]
        public void SignedShortLivedProgramsAreNotReported()
        {
            var dir = TestDirs.New();
            var engine = new Engine(dir);
            try
            {
                engine.StartProcessWatch();
                engine.Scan();
                using (var p = Process.Start(new ProcessStartInfo(Ping(), "-n 2 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
                    p.WaitForExit(10000);
                Thread.Sleep(800);
                Assert.DoesNotContain(engine.Scan().Events, e => e.Message.IndexOf("ping.exe", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally { engine.StopProcessWatch(); TestDirs.Delete(dir); }
        }
    }
}