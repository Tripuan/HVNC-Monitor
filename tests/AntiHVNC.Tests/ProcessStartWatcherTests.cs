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
        public void UnknownStartTimesStillMatchByPid()
        {
            var records = new List<ProcessStart> { Rec(7, 0, "protected.exe") };
            Assert.Equal("protected.exe", ProcessStartWatcher.FindParent(records, 7, 123456).Name);
            Assert.Equal("protected.exe", ProcessStartWatcher.FindParent(records, 7, 0).Name);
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

    /// Real processes: the watcher must notice a child that starts and exits between two scans.
    public class ProcessStartWatcherLiveTests
    {
        private static string Ping() => Path.Combine(Environment.SystemDirectory, "PING.EXE");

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
                Thread.Sleep(800);   // a few polls after the exit

                var exited = w.TakeExited();
                var rec = exited.FirstOrDefault(r => r.Pid == child);
                Assert.NotNull(rec);
                Assert.Equal(Process.GetCurrentProcess().Id, rec.ParentPid);
                Assert.Equal(Ping(), rec.Path, StringComparer.OrdinalIgnoreCase);
                Assert.NotNull(rec.GoneUtc);
                Assert.True(rec.Created > 0);
            }
        }

        [Fact]
        public void EngineReportsAShortLivedUnsignedProgramInTheTimeline()
        {
            var dir = TestDirs.New();
            try
            {
                // an unsigned program: a copy of the (unsigned) monitor itself, run for one quick report
                string exe = Path.Combine(dir, "quick-unsigned.exe");
                File.Copy(typeof(Engine).Assembly.Location, exe);
                var engine = new Engine(dir);
                engine.StartProcessWatch();
                engine.Scan();                                   // baseline: the child does not exist yet

                using (var p = Process.Start(new ProcessStartInfo(exe, "--report \"" + Path.Combine(dir, "r.csv") + "\"")
                       { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir }))
                    p.WaitForExit(60000);
                Thread.Sleep(800);

                var snap = engine.Scan();
                var ev = snap.Events.FirstOrDefault(e => e.Message.Contains("Short-lived program ran: quick-unsigned.exe"));
                Assert.NotNull(ev);
                Assert.Equal("Gray", ev.Level);                  // information, not an alarm on its own
                Assert.Contains("not signed", ev.Message);
                Assert.Contains("started by", ev.Message);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void SignedShortLivedProgramsAreNotReported()
        {
            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                engine.StartProcessWatch();
                engine.Scan();
                using (var p = Process.Start(new ProcessStartInfo(Ping(), "-n 2 127.0.0.1") { UseShellExecute = false, CreateNoWindow = true }))
                    p.WaitForExit(10000);
                Thread.Sleep(800);
                Assert.DoesNotContain(engine.Scan().Events, e => e.Message.Contains("PING.EXE") || e.Message.Contains("ping.exe"));
            }
            finally { TestDirs.Delete(dir); }
        }
    }
}
