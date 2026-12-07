using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using AntiHvnc;
using Xunit;

namespace AntiHvnc.Tests
{
    public class PortTableTests
    {
        [Theory]
        [InlineData(443, "Web")]
        [InlineData(3389, "Remote")]
        [InlineData(56001, "Malware")]
        [InlineData(56003, "Malware")]
        [InlineData(4782, "Rat")]
        [InlineData(2404, "Rat")]
        [InlineData(4444, "Weak")]  // Metasploit / Meterpreter default, but also Selenium Grid / I2P: Orange at most
        public void KnownPortsHaveTheRightKind(int port, string kind)
        {
            Assert.True(Engine.Ports.ContainsKey(port), "port " + port + " missing");
            Assert.Equal(kind, Engine.Ports[port].Kind);
        }

        [Fact]
        public void ALoopbackListenerOnAWeakPortGetsNoRow()
        {
            // Selenium Grid, I2P or a dev server on 127.0.0.1:4444 must not show up in the Network tab
            System.Net.Sockets.TcpListener l;
            try { l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 4444); l.Start(); }
            catch (System.Net.Sockets.SocketException) { return; }   // port in use on this machine: nothing to test
            var dir = TestDirs.New();
            try
            {
                var snap = new Engine(dir).Scan();
                int pid = System.Diagnostics.Process.GetCurrentProcess().Id;
                Assert.DoesNotContain(snap.Connections, c => c.Pid == pid && c.Port == 4444);
            }
            finally { l.Stop(); TestDirs.Delete(dir); }
        }

        [Fact]
        public void EveryPortHasANameAndAValidKind()
        {
            var kinds = new[] { "Web", "Remote", "Rat", "Weak", "Malware" };
            foreach (var p in Engine.Ports)
            {
                Assert.False(string.IsNullOrWhiteSpace(p.Value.Name), "port " + p.Key);
                Assert.Contains(p.Value.Kind, kinds);
            }
        }
    }

    public class OptionsTests
    {
        [Fact]
        public void ParsesAllOptions()
        {
            var o = Options.Parse(new[] { "--interval", "5", "--NO-ELEVATE", "--report", "out.csv", "--screenshot-tile", "3" });
            Assert.Equal(5, o.Interval);
            Assert.True(o.NoElevate);
            Assert.Equal("out.csv", o.ReportFile);
            Assert.Equal(3, o.ScreenshotTile);
        }

        [Theory]
        [InlineData("0", 1)]
        [InlineData("999", 60)]
        [InlineData("abc", 3)]
        public void IntervalIsClamped(string value, int expected)
        {
            Assert.Equal(expected, Options.Parse(new[] { "--interval", value }).Interval);
        }

        [Fact]
        public void MissingValueDoesNotThrow()
        {
            var o = Options.Parse(new[] { "--report" });
            Assert.Null(o.ReportFile);
        }

        [Fact]
        public void RestartArgsKeepTheInterval()
        {
            Assert.Equal("--no-elevate --interval 7", Options.Parse(new[] { "--interval", "7" }).ToArgs());
        }
    }

    public class TrustFileTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "AntiHvncTests-" + Guid.NewGuid().ToString("N"));

        public TrustFileTests() { Directory.CreateDirectory(_dir); }
        public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

        [Fact]
        public void RoundTripKeepsPathsWithBackslashesQuotesAndUnicode()
        {
            var file = Path.Combine(_dir, "trusted.json");
            var map = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>(@"C:\Program Files\App\app.exe", "ABC123"),
                new KeyValuePair<string, string>(@"C:\Users\Тест\odd ""name"".exe", "DEF456"),
            };
            TrustJson.Write(file, map);
            var back = TrustJson.Read(file);
            Assert.Equal(map, back);
        }

        [Fact]
        public void ReadsTheFormatWrittenByThePowerShellVersion()
        {
            var file = Path.Combine(_dir, "trusted.json");
            File.WriteAllText(file, "{\r\n  \"C:\\\\Tools\\\\a.exe\":  \"AA\",\r\n  \"C:\\u005cTools\\u005cb.exe\" : \"BB\"\r\n}");
            var back = TrustJson.Read(file);
            Assert.Equal(2, back.Count);
            Assert.Equal(@"C:\Tools\a.exe", back[0].Key);
            Assert.Equal(@"C:\Tools\b.exe", back[1].Key);
            Assert.Equal("BB", back[1].Value);
        }

        [Fact]
        public void AddAndRemoveUserTrustUpdatesTheFile()
        {
            var target = Path.Combine(_dir, "sample.exe");
            File.WriteAllText(target, "not really a program");
            var engine = new Engine(_dir);

            engine.AddUserTrust(target);
            var entries = TrustJson.Read(engine.TrustFile);
            Assert.Single(entries);
            Assert.Equal(target, entries[0].Key, StringComparer.OrdinalIgnoreCase);
            Assert.Equal(Engine.ComputeHash(target), entries[0].Value, StringComparer.OrdinalIgnoreCase);

            engine.RemoveUserTrust(target);
            Assert.Empty(TrustJson.Read(engine.TrustFile));
        }
    }

    public class HashTests
    {
        [Fact]
        public void ComputeHashIsSha256Hex()
        {
            var file = Path.GetTempFileName();
            try
            {
                File.WriteAllText(file, "abc");
                Assert.Equal("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD", Engine.ComputeHash(file));
            }
            finally { File.Delete(file); }
        }
    }

    /// Calls the real Windows APIs. They need no admin rights, so they run on the CI runner too.
    public class NativeTests
    {
        [Fact]
        public void ProcessListContainsThisTestProcess()
        {
            int self = Process.GetCurrentProcess().Id;
            var me = Native.GetProcesses().FirstOrDefault(p => p.Pid == self);
            Assert.NotNull(me);
            Assert.False(string.IsNullOrEmpty(me.Path));
        }

        [Fact]
        public void DefaultDesktopIsListed()
        {
            // a service session (some CI agents) may have no interactive desktop; only check when one exists
            var desktops = Native.GetDesktops();
            if (desktops.Count > 0) Assert.Contains("Default", desktops, StringComparer.OrdinalIgnoreCase);
        }

        [Fact]
        public void TcpTableReturnsWithoutError()
        {
            Assert.NotNull(Native.GetTcpConnections());
        }

        [Fact]
        public void WindowsFileIsSignedByMicrosoft()
        {
            var notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "kernel32.dll");
            var sig = Native.VerifySignature(notepad);
            Assert.Equal("Valid", sig.Status.ToString());
            Assert.Contains("Microsoft", sig.Signer ?? "");
        }

        [Fact]
        public void UnsignedFileIsReportedAsNotSigned()
        {
            var file = Path.Combine(Path.GetTempPath(), "antihvnc-unsigned-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(file, new byte[] { (byte)'M', (byte)'Z', 0, 0 });
            try { Assert.NotEqual("Valid", Native.VerifySignature(file).Status.ToString()); }
            finally { File.Delete(file); }
        }

        // There is no positive test for SignerRevokedOffline: it needs a file signed with a certificate that Windows
        // has cached as revoked, or one in the machine's Disallowed store, and adding either would change the
        // test machine's certificate stores. The positive path is the X509ChainStatusFlags check in Native.cs.
        [Fact]
        public void ValidlySignedFileIsNotReportedAsRevoked()
        {
            // the test host carries an embedded Microsoft signature
            var host = Process.GetCurrentProcess().MainModule.FileName;
            Assert.Equal("Valid", Native.VerifySignature(host).Status);   // otherwise the checks below prove nothing
            Assert.False(Native.SignerRevokedOffline(host));
            Assert.NotEqual("Revoked", Native.VerifySignature(host).Status);
        }

        [Fact]
        public void RevocationCheckIsQuietForUnsignedAndMissingFiles()
        {
            var file = Path.Combine(Path.GetTempPath(), "antihvnc-unsigned-" + Guid.NewGuid().ToString("N") + ".exe");
            File.WriteAllBytes(file, new byte[] { (byte)'M', (byte)'Z', 0, 0 });
            try { Assert.False(Native.SignerRevokedOffline(file)); }
            finally { File.Delete(file); }
            Assert.False(Native.SignerRevokedOffline(Path.Combine(Path.GetTempPath(), "does-not-exist-" + Guid.NewGuid().ToString("N") + ".exe")));
        }

        [Fact]
        public void ScanFindsDesktopApisInTheMonitorItself()
        {
            var exe = typeof(Engine).Assembly.Location;
            var r = Native.ScanFile(exe);
            Assert.Null(r.Error);
            var all = string.Join(" ", (r.Imports ?? new string[0]).Concat(r.Strings ?? new string[0]));
            Assert.Contains("CreateDesktop", all);
        }
    }

    /// Runs a full scan the same way the window does. The result colour depends on the machine, so only
    /// the shape of the snapshot is checked.
    public class ScanSmokeTests
    {
        [Fact]
        public void FullScanProducesProcessesAndDesktops()
        {
            var dir = Path.Combine(Path.GetTempPath(), "AntiHvncScan-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var snap = new Engine(dir).Scan();
                Assert.NotEmpty(snap.Processes);
                Assert.All(snap.Processes, p => Assert.Contains(p.Level, new[] { "Green", "Gray", "Orange", "Red", "Info" }));
                var self = snap.Processes.FirstOrDefault(p => p.Pid == Process.GetCurrentProcess().Id);
                Assert.NotNull(self);
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }
    }
}
