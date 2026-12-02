using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using Xunit;

namespace AntiHvnc.Tests
{
    public class AlertHistoryTests
    {
        private static EventItem Ev(string level, string msg, int minutesAgo = 0) =>
            new EventItem { Time = new DateTime(2026, 12, 3, 10, 0, 0, DateTimeKind.Local).AddMinutes(-minutesAgo), Level = level, Message = msg };

        [Fact]
        public void OneLinePerEventWithTimeLevelAndMessage()
        {
            string line = AlertHistory.Format(Ev("Red", "Hidden desktop 'X': \"quoted\"\r\nsecond line \\ back"));
            Assert.DoesNotContain("\n", line);
            Assert.StartsWith("{\"time\":\"2026-12-03T10:00:00.000", line);
            Assert.Contains("\"level\":\"Red\"", line);
            var back = AlertHistory.Parse(line);
            Assert.Equal("Red", back.Level);
            Assert.Equal("Hidden desktop 'X': \"quoted\"\r\nsecond line \\ back", back.Message);
            Assert.Equal(new DateTime(2026, 12, 3, 10, 0, 0), back.Time);
        }

        [Fact]
        public void NonAsciiTextSurvives()
        {
            var back = AlertHistory.Parse(AlertHistory.Format(Ev("Orange", "Программа → 程序 ✓")));
            Assert.Equal("Программа → 程序 ✓", back.Message);
        }

        [Theory]
        [InlineData("")]
        [InlineData("not json")]
        [InlineData("{\"time\":\"yesterday\",\"level\":\"Red\",\"message\":\"x\"}")]
        [InlineData("{\"time\":\"2026-12-03T10:00:00+01:00\",\"message\":\"no level\"}")]
        [InlineData("{\"time\":\"2026-12-03T10:00:00+01:00\",\"level\":\"Red\"")]
        public void DamagedLinesAreSkipped(string line) => Assert.Null(AlertHistory.Parse(line));

        [Fact]
        public void LoadReturnsTheNewestEventsOldestFirstAndSkipsDamagedLines()
        {
            var dir = TestDirs.New();
            try
            {
                for (int i = 5; i >= 1; i--) AlertHistory.Append(dir, Ev("Orange", "event " + i, i));
                File.AppendAllText(Path.Combine(dir, AlertHistory.FileName), "garbage line\n");
                var list = AlertHistory.Load(dir, 3);
                Assert.Equal(new[] { "event 3", "event 2", "event 1" }, list.Select(e => e.Message));
                Assert.Empty(AlertHistory.Load(Path.Combine(dir, "missing"), 10));
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void BigFileIsRotatedAndBothFilesAreRead()
        {
            var dir = TestDirs.New();
            try
            {
                AlertHistory.Append(dir, Ev("Red", "old", 2), 10);
                AlertHistory.Append(dir, Ev("Green", "new", 1), 10);   // file is over 10 bytes: rotated first
                Assert.True(File.Exists(Path.Combine(dir, "alerts.1.jsonl")));
                Assert.Equal(new[] { "old", "new" }, AlertHistory.Load(dir, 10).Select(e => e.Message));
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void TheEngineKeepsEveryAlertInTheHistory()
        {
            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                engine.Scan();   // the first scan always adds "Monitoring started"
                Assert.Contains(AlertHistory.Load(engine.LogDir, 100), e => e.Message.StartsWith("Monitoring started"));
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    public class EventLogOutputTests
    {
        [Theory]
        [InlineData("Red", 1001, EventLogEntryType.Error)]
        [InlineData("Orange", 1002, EventLogEntryType.Warning)]
        [InlineData("Green", 1003, EventLogEntryType.Information)]
        [InlineData("Gray", 1003, EventLogEntryType.Information)]
        public void LevelsMapToEventIdsAndTypes(string level, int id, EventLogEntryType type)
        {
            Assert.Equal(id, EventLogOutput.EventId(level));
            Assert.Equal(type, EventLogOutput.EntryType(level));
        }

        [Fact]
        public void OffByDefault() => Assert.False(new AppSettings().WriteEventLog);

        [Fact]
        public void WritingNeverRegistersTheSourceByItself()
        {
            if (EventLogOutput.SourceExists()) return;   // a real setup on this PC: write nothing into it
            EventLogOutput.Write(new EventItem { Time = DateTime.Now, Level = "Red", Message = "test" });
            Assert.False(EventLogOutput.SourceExists());   // WriteEntry would have created it as Administrator
        }

        [Fact]
        public void OnlyTheEndOfABigFileIsRead()
        {
            var dir = TestDirs.New();
            try
            {
                string f = Path.Combine(dir, "big.jsonl");
                File.WriteAllText(f, new string('x', 5000) + "\nline A\nline B\n");
                var lines = AlertHistory.TailLines(f, 20);
                Assert.Equal(new[] { "line A", "line B", "" }, lines);   // the cut "xxx" line is dropped
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void SourceIsRegisteredAndRemovedAsAdministrator()
        {
            bool admin;
            using (var id = WindowsIdentity.GetCurrent()) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            // never touch a source the user already registered (the monitor may be set up on this PC)
            if (!admin || EventLogOutput.SourceExists()) return;
            try
            {
                Assert.Null(EventLogOutput.Enable());
                Assert.True(EventLogOutput.SourceExists());
            }
            finally { Assert.Null(EventLogOutput.Disable()); }
            Assert.False(EventLogOutput.SourceExists());
        }
    }
}
