using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using Xunit;

namespace AntiHvnc.Tests
{
    public class SteadyUploadRuleTests
    {
        private static readonly DateTime Now = new DateTime(2026, 12, 2, 12, 0, 0, DateTimeKind.Utc);

        /// One sample every 2 s ending now, with the given KB/s values (oldest first).
        private static List<Tuple<DateTime, double>> Samples(params double[] kbps) =>
            kbps.Select((v, i) => Tuple.Create(Now.AddSeconds(-2 * (kbps.Length - 1 - i)), v * 1024)).ToList();

        [Fact]
        public void SteadyStreamForTwentySecondsIsReported()
        {
            var up = UploadMonitor.FindSteady(Samples(300, 320, 310, 330, 300, 320, 310, 300, 320, 310, 300), Now);
            Assert.NotNull(up);
            Assert.InRange(up.AverageBytesPerSecond / 1024, 300, 330);
            Assert.True(up.Seconds >= 20);
        }

        [Fact]
        public void TooShortIsNotReported() =>
            Assert.Null(UploadMonitor.FindSteady(Samples(500, 500, 500, 500, 500), Now));   // 10 s

        [Fact]
        public void APauseBreaksIt() =>
            Assert.Null(UploadMonitor.FindSteady(Samples(300, 300, 300, 300, 0, 300, 300, 300, 300, 300, 300), Now));

        [Fact]
        public void SlowBackgroundTrafficIsNotReported() =>
            Assert.Null(UploadMonitor.FindSteady(Samples(100, 110, 90, 100, 120, 100, 95, 100, 105, 100, 110), Now));

        [Fact]
        public void OldSamplesDoNotCount()
        {
            // a steady stream that stopped a minute ago
            var old = Samples(300, 300, 300, 300, 300, 300, 300, 300, 300, 300, 300).Select(s => Tuple.Create(s.Item1.AddMinutes(-1), s.Item2)).ToList();
            Assert.Null(UploadMonitor.FindSteady(old, Now));
        }

        [Fact]
        public void ReasonIsOrangeAloneAndRedWithAnotherRedFinding()
        {
            var up = new SteadyUpload { AverageBytesPerSecond = 320 * 1024, Seconds = 22 };
            var orange = Engine.SteadyUploadReason(up, otherRedFinding: false);
            Assert.Equal("Orange", orange.Item1);
            Assert.Contains("about 320 KB/s for 22 s", orange.Item2);
            Assert.Contains("not validly signed", orange.Item2);
            Assert.Equal("Red", Engine.SteadyUploadReason(up, otherRedFinding: true).Item1);
            Assert.Null(Engine.SteadyUploadReason(null, true));
        }
    }

    public class TcpEstatsInteropTests
    {
        [Fact]
        public void StructSizesMatchTheWindowsHeaders()
        {
            Assert.Equal(20, Marshal.SizeOf<Native.MIB_TCPROW>());   // tcpmib.h: 5 x DWORD
            Assert.Equal(96, Native.EstatsRodSize);                  // tcpestats.h TCP_ESTATS_DATA_ROD_v0 on x64
        }

        [Fact]
        public void Ipv4RowsCarryTheRawRowForTheCounters()
        {
            var rows = Native.GetTcpConnections();
            Assert.All(rows.Where(r => !r.LocalAddress.Contains(":")), r => Assert.NotNull(r.Raw4));
            Assert.All(rows.Where(r => r.LocalAddress.Contains(":") && !r.LocalAddress.StartsWith("::ffff:")), r => Assert.Null(r.Raw4));
        }

        [Theory]
        [InlineData("127.0.0.1", true)]
        [InlineData("127.12.0.5", true)]
        [InlineData("0.0.0.0", true)]
        [InlineData("10.0.0.5", false)]        // LAN still counts (an attacker can be on the network)
        [InlineData("203.0.113.10", false)]
        public void LoopbackIsIgnored(string remote, bool loopback) => Assert.Equal(loopback, UploadMonitor.IsLoopback(remote));

        [Fact]
        public void UploadsAreNotMeasuredUnlessTheUserTurnedItOn()
        {
            var dir = TestDirs.New();
            var engine = new Engine(dir);
            try
            {
                engine.StartProcessWatch();          // WatchUploads defaults to off
                Assert.False(engine.WatchUploads);
                Assert.False(engine.MeasuringUploads);
                engine.SetUploadWatch(true);
                engine.SetUploadWatch(false);        // turning it off again stops it at once
                Assert.False(engine.MeasuringUploads);
            }
            finally { engine.StopProcessWatch(); TestDirs.Delete(dir); }
        }

        [Fact]
        public void WithoutAdministratorTheMonitorStaysInactive()
        {
            bool admin;
            using (var id = WindowsIdentity.GetCurrent()) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            using (var m = new UploadMonitor())
            {
                m.Start();
                Thread.Sleep(2500);
                if (!admin) Assert.False(m.Available);   // Windows refuses the byte counters: nothing measured, nothing reported
            }
        }
    }
}
