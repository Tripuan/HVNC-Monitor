using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace AntiHvnc.Tests
{
    public class ThreatIntelMatchTests
    {
        private const string Sample = @"{
          ""format"": 1, ""generated"": ""2026-11-30T04:23:00Z"",
          ""sources"": [ { ""name"": ""ThreatFox"", ""url"": ""https://threatfox.abuse.ch"", ""license"": ""CC0"", ""count"": 4, ""note"": null } ],
          ""servers"": [
            { ""ip"": ""203.0.113.10"", ""port"": 56001, ""family"": ""PureHVNC"", ""source"": ""ThreatFox"", ""confidence"": 100, ""lastSeen"": ""2026-11-30"", ""ref"": ""https://threatfox.abuse.ch/ioc/1001/"" },
            { ""ip"": ""203.0.113.11"", ""port"": 4782, ""family"": ""Quasar RAT"", ""source"": ""ThreatFox"", ""confidence"": 50, ""lastSeen"": null, ""ref"": null },
            { ""ip"": ""2001:db8::66"", ""port"": 443, ""family"": ""Remcos"", ""source"": ""ThreatFox"", ""confidence"": 100, ""lastSeen"": null, ""ref"": null },
            { ""ip"": ""198.51.100.7"", ""port"": 0, ""family"": ""Emotet"", ""source"": ""Mine"", ""confidence"": 80, ""lastSeen"": null, ""ref"": null }
          ],
          ""domains"": [
            { ""domain"": ""evil-hvnc.example"", ""family"": ""LOBSHOT"", ""source"": ""ThreatFox"", ""confidence"": 90, ""lastSeen"": null, ""ref"": null }
          ]
        }";

        private static ThreatIntel Load() => ThreatIntel.FromFiles(ThreatIntel.ParseFile(Sample));

        [Fact]
        public void ExactIpAndPortWithHighConfidenceIsRed()
        {
            var hit = Load().Match("203.0.113.10", 56001, null);
            Assert.NotNull(hit);
            Assert.Equal("Red", hit.Level);
            Assert.Equal("PureHVNC", hit.Family);
            Assert.Contains("PureHVNC", hit.Describe());
            Assert.Contains("203.0.113.10:56001", hit.Describe());
        }

        [Fact]
        public void LowConfidenceIsOrange()
        {
            Assert.Equal("Orange", Load().Match("203.0.113.11", 4782, null).Level);
        }

        [Fact]
        public void SameIpOtherPortIsOrangeNotRed()
        {
            var hit = Load().Match("203.0.113.10", 443, null);
            Assert.NotNull(hit);
            Assert.Equal("Orange", hit.Level);
            Assert.Equal("ip", hit.Kind);
        }

        [Fact]
        public void PortZeroMeansAnyPort()
        {
            Assert.Equal("Red", Load().Match("198.51.100.7", 12345, null).Level);
        }

        [Theory]
        [InlineData("::ffff:203.0.113.10")]
        [InlineData("[203.0.113.10]")]
        public void Ipv4MappedAndBracketedAddressesMatch(string ip)
        {
            Assert.NotNull(Load().Match(ip, 56001, null));
        }

        [Fact]
        public void Ipv6Matches()
        {
            Assert.Equal("Red", Load().Match("2001:DB8:0:0:0:0:0:66", 443, null).Level);
        }

        [Theory]
        [InlineData("evil-hvnc.example")]
        [InlineData("cdn.evil-hvnc.example")]
        [InlineData("EVIL-HVNC.EXAMPLE.")]
        public void DomainAndSubdomainsMatch(string host)
        {
            var hit = Load().Match("192.0.2.1", 443, host);
            Assert.NotNull(hit);
            Assert.Equal("domain", hit.Kind);
            Assert.Equal("Red", hit.Level);
        }

        [Theory]
        [InlineData("192.0.2.1", 443, null)]
        [InlineData("192.0.2.1", 443, "example")]          // parent-domain walk never reaches a bare TLD
        [InlineData("192.0.2.1", 443, "notevil-hvnc.example")]
        [InlineData("127.0.0.1", 56001, null)]
        [InlineData("not-an-ip", 56001, null)]
        public void UnlistedEndpointsDoNotMatch(string ip, int port, string host)
        {
            Assert.Null(Load().Match(ip, port, host));
        }

        [Fact]
        public void EmptyIntelNeverMatchesAndSaysNotDownloaded()
        {
            Assert.Null(ThreatIntel.Empty.Match("203.0.113.10", 56001, "evil-hvnc.example"));
            Assert.Contains("not downloaded", ThreatIntel.Empty.StatusText(DateTime.UtcNow));
        }

        [Fact]
        public void StatusShowsCountsAndStaleness()
        {
            var ti = Load();
            Assert.Equal(4, ti.ServerCount);
            Assert.Equal(1, ti.DomainCount);
            Assert.False(ti.IsStale(new DateTime(2026, 12, 2, 0, 0, 0, DateTimeKind.Utc)));
            Assert.True(ti.IsStale(new DateTime(2026, 12, 20, 0, 0, 0, DateTimeKind.Utc)));
            Assert.Contains("OUT OF DATE", ti.StatusText(new DateTime(2026, 12, 20, 0, 0, 0, DateTimeKind.Utc)));
        }

        [Fact]
        public void UnsupportedFormatIsRejected()
        {
            Assert.ThrowsAny<Exception>(() => ThreatIntel.ParseFile(Sample.Replace("\"format\": 1", "\"format\": 2")));
        }

        [Fact]
        public void LocalListIsMergedAndBrokenFilesDoNotThrow()
        {
            var dir = TestDirs.New();
            try
            {
                File.WriteAllText(Path.Combine(dir, ThreatIntel.FileName), "{ this is not json");
                File.WriteAllText(Path.Combine(dir, ThreatIntel.LocalFileName),
                    "{\"format\":1,\"servers\":[{\"ip\":\"192.0.2.99\",\"port\":9999,\"family\":\"Mine\",\"confidence\":100}],\"domains\":[]}");
                var ti = ThreatIntel.Load(dir);
                Assert.NotNull(ti.LoadError);
                Assert.True(ti.HasLocalList);
                Assert.Equal("Red", ti.Match("192.0.2.99", 9999, null).Level);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    public class ThreatIntelDownloadTests
    {
        private sealed class FakeHandler : HttpMessageHandler
        {
            private readonly Dictionary<string, byte[]> _files;
            public FakeHandler(Dictionary<string, byte[]> files) { _files = files; }
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                var r = _files.TryGetValue(request.RequestUri.ToString(), out var b)
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(b) }
                    : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new ByteArrayContent(new byte[0]) };
                return Task.FromResult(r);
            }
        }

        private const string Url = "https://example.test/intel.json";
        private static readonly byte[] Good = Encoding.UTF8.GetBytes(
            "{\"format\":1,\"generated\":\"2026-11-30T04:23:00Z\",\"servers\":[{\"ip\":\"203.0.113.10\",\"port\":56001,\"family\":\"PureHVNC\",\"confidence\":100}],\"domains\":[]}");

        private static byte[] Sha(byte[] b)
        {
            using (var s = SHA256.Create())
                return Encoding.ASCII.GetBytes(BitConverter.ToString(s.ComputeHash(b)).Replace("-", "") + "  intel.json\n");
        }

        [Fact]
        public async Task GoodDownloadReplacesTheFile()
        {
            var dir = TestDirs.New();
            try
            {
                var h = new FakeHandler(new Dictionary<string, byte[]> { [Url] = Good, [Url + ".sha256"] = Sha(Good) });
                var r = await ThreatIntel.DownloadAsync(dir, Url, h);
                Assert.True(r.Ok, r.Message);
                Assert.True(File.Exists(Path.Combine(dir, ThreatIntel.FileName)));
                Assert.Equal(1, r.Intel.ServerCount);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public async Task HashMismatchKeepsTheOldFile()
        {
            var dir = TestDirs.New();
            try
            {
                var target = Path.Combine(dir, ThreatIntel.FileName);
                File.WriteAllText(target, "old");
                var tampered = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Good).Replace("56001", "56002"));
                var h = new FakeHandler(new Dictionary<string, byte[]> { [Url] = tampered, [Url + ".sha256"] = Sha(Good) });
                var r = await ThreatIntel.DownloadAsync(dir, Url, h, TimeSpan.Zero);
                Assert.False(r.Ok);
                Assert.Contains("SHA256", r.Message);
                Assert.Contains("try again", r.Message);
                Assert.Equal("old", File.ReadAllText(target));
            }
            finally { TestDirs.Delete(dir); }
        }

        /// Serves the old checksum for the first few requests, like GitHub's download links right after an upload.
        private sealed class StaleThenFreshHandler : HttpMessageHandler
        {
            private readonly byte[] _staleSha;
            private int _shaRequests;
            public int ShaRequests => _shaRequests;
            public int StaleFor;
            public StaleThenFreshHandler(byte[] staleSha) { _staleSha = staleSha; }
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                byte[] body;
                if (request.RequestUri.ToString().EndsWith(".sha256"))
                    body = Interlocked.Increment(ref _shaRequests) <= StaleFor ? _staleSha : Sha(Good);
                else
                    body = Good;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
            }
        }

        [Fact]
        public async Task StaleChecksumRightAfterUploadIsRetried()
        {
            var dir = TestDirs.New();
            try
            {
                var h = new StaleThenFreshHandler(Encoding.ASCII.GetBytes(new string('0', 64) + "  intel.json\n")) { StaleFor = 2 };
                var r = await ThreatIntel.DownloadAsync(dir, Url, h, TimeSpan.Zero);
                Assert.True(r.Ok, r.Message);
                Assert.Equal(3, h.ShaRequests);
                Assert.Equal(1, r.Intel.ServerCount);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public async Task RetriesStopAfterTheLimit()
        {
            var dir = TestDirs.New();
            try
            {
                var h = new StaleThenFreshHandler(Encoding.ASCII.GetBytes(new string('0', 64) + "\n")) { StaleFor = int.MaxValue };
                var r = await ThreatIntel.DownloadAsync(dir, Url, h, TimeSpan.Zero);
                Assert.False(r.Ok);
                Assert.Equal(ThreatIntel.MismatchRetries + 1, h.ShaRequests);
                Assert.False(File.Exists(Path.Combine(dir, ThreatIntel.FileName)));
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public async Task InvalidContentKeepsTheOldFile()
        {
            var dir = TestDirs.New();
            try
            {
                var target = Path.Combine(dir, ThreatIntel.FileName);
                File.WriteAllText(target, "old");
                var bad = Encoding.UTF8.GetBytes("<html>not json</html>");
                var h = new FakeHandler(new Dictionary<string, byte[]> { [Url] = bad, [Url + ".sha256"] = Sha(bad) });
                var r = await ThreatIntel.DownloadAsync(dir, Url, h);
                Assert.False(r.Ok);
                Assert.Equal("old", File.ReadAllText(target));
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public async Task MissingFileReportsAnError()
        {
            var dir = TestDirs.New();
            try
            {
                var r = await ThreatIntel.DownloadAsync(dir, Url, new FakeHandler(new Dictionary<string, byte[]>()));
                Assert.False(r.Ok);
                Assert.Contains("404", r.Message);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    /// Runs tools\Build-ThreatIntel.ps1 on sample feeds and checks the monitor can read what it writes.
    public class IntelBuilderTests
    {
        [Fact]
        public void BuilderOutputIsReadableAndFiltered()
        {
            string repo = TestDirs.RepoRoot();
            string script = Path.Combine(repo, "tools", "Build-ThreatIntel.ps1");
            string fx = Path.Combine(repo, "tests", "AntiHVNC.Tests", "fixtures");
            var dir = TestDirs.New();
            try
            {
                string outFile = Path.Combine(dir, "intel.json");
                var psi = new ProcessStartInfo("powershell.exe",
                    "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" -Offline -OutFile \"" + outFile + "\"" +
                    " -ThreatFoxFile \"" + Path.Combine(fx, "threatfox-sample.json") + "\"" +
                    " -FeodoFile \"" + Path.Combine(fx, "feodo-sample.json") + "\"" +
                    " -MalwareBazaarFile \"" + Path.Combine(fx, "malwarebazaar-sample.json") + "\"" +
                    " -LolDriversFile \"" + Path.Combine(fx, "loldrivers-sample.json") + "\"")
                { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
                // dotnet test may hand down a PowerShell 7 module path, which breaks Windows PowerShell module loading
                psi.EnvironmentVariables.Remove("PSModulePath");
                using (var p = Process.Start(psi))
                {
                    string err = p.StandardError.ReadToEnd();
                    p.StandardOutput.ReadToEnd();
                    p.WaitForExit(120000);
                    Assert.True(p.ExitCode == 0, "builder failed: " + err);
                }

                var ti = ThreatIntel.FromFiles(ThreatIntel.ParseFile(File.ReadAllText(outFile)));
                // ThreatFox: 1001 PureHVNC (kept), 1002 Quasar conf 50 (kept, Orange), 1003 private IP (dropped),
                // 1004 domain (kept), 1005 payload_delivery (dropped), 1006 conf 25 (dropped), 1007 hash (ignored).
                // Feodo: 2 servers + 203.0.113.10:56001 duplicate (merged, highest confidence wins).
                Assert.Equal(4, ti.ServerCount);
                Assert.Equal(1, ti.DomainCount);
                var pure = ti.Match("203.0.113.10", 56001, null);
                Assert.Equal("Red", pure.Level);
                Assert.Equal(100, pure.Confidence);
                Assert.Equal("Orange", ti.Match("203.0.113.11", 4782, null).Level);
                Assert.Null(ti.Match("192.168.1.5", 443, null));
                Assert.Null(ti.Match("203.0.113.12", 80, null));
                Assert.Null(ti.Match("203.0.113.13", 443, null));
                Assert.Equal("Red", ti.Match("198.51.100.20", 8080, null).Level);
                Assert.Equal("Red", ti.Match("1.1.1.1", 443, "x.evil-hvnc.example").Level);
                Assert.Equal(4, ti.Sources.Count);

                // MalwareBazaar: exe + dll kept, docx and the broken hash dropped.
                // LOLDrivers: vulnerable (verified), malicious (unverified -> 60 %), and one malicious driver whose hash is also
                // a MalwareBazaar sample (one entry; the MalwareBazaar "malware" entry wins the tie by order, both are Red).
                Assert.Equal(4, ti.FileCount);
                Assert.Equal(2, ti.DriverCount);
                var mb = ti.MatchFile("1111111111111111111111111111111111111111111111111111111111111111");
                Assert.Equal("Red", mb.Level);
                Assert.Equal("malware", mb.Kind);
                Assert.Equal("PureHVNC", mb.Family);
                Assert.Equal("https://bazaar.abuse.ch/sample/1111111111111111111111111111111111111111111111111111111111111111/", mb.Ref);
                Assert.Null(ti.MatchFile("3333333333333333333333333333333333333333333333333333333333333333"));
                var vuln = ti.MatchFile("4444444444444444444444444444444444444444444444444444444444444444");
                Assert.Equal("Orange", vuln.Level);
                Assert.Equal("vulnerable-driver", vuln.Kind);
                Assert.Equal("vuln-example.sys", vuln.Name);
                Assert.Equal("https://www.loldrivers.io/drivers/aaaaaaaa-0000-0000-0000-000000000001/", vuln.Ref);
                var evil = ti.MatchFile("5555555555555555555555555555555555555555555555555555555555555555");
                Assert.Equal("malicious-driver", evil.Kind);
                Assert.Equal("Orange", evil.Level);   // unverified entry: 60 % confidence
                Assert.Equal("evil-example.sys", evil.Name);
                Assert.Equal("Red", ti.MatchFile("2222222222222222222222222222222222222222222222222222222222222222").Level);

                // the .sha256 file matches, as the download code expects
                string sha = File.ReadAllText(outFile + ".sha256").Split(' ')[0];
                using (var s = SHA256.Create())
                    Assert.Equal(BitConverter.ToString(s.ComputeHash(File.ReadAllBytes(outFile))).Replace("-", ""), sha, StringComparer.OrdinalIgnoreCase);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    /// End to end: a real TCP connection to an address that is on the list must turn red in a scan.
    public class EngineThreatIntelTests
    {
        private static IPAddress LanAddress() =>
            NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Select(a => a.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a) &&
                                     !a.ToString().StartsWith("169.254."));

        [Fact]
        public void ConnectionToListedServerIsRedAndFlagsTheProgram()
        {
            var ip = LanAddress();
            if (ip == null) return;   // no network adapter (rare on CI): nothing to connect to

            var listener = new TcpListener(IPAddress.Any, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var dir = TestDirs.New();
            try
            {
                using (var client = new TcpClient())
                {
                    client.Connect(ip, port);
                    using (var server = listener.AcceptTcpClient())
                    {
                        var engine = new Engine(dir);
                        engine.SetIntel(ThreatIntel.FromFiles(ThreatIntel.ParseFile(
                            "{\"format\":1,\"generated\":\"" + DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") +
                            "\",\"servers\":[{\"ip\":\"" + ip + "\",\"port\":" + port +
                            ",\"family\":\"TestHVNC\",\"source\":\"unit test\",\"confidence\":100,\"ref\":\"https://example.test/ioc/1\"}],\"domains\":[]}")));

                        var snap = engine.Scan();
                        int self = Process.GetCurrentProcess().Id;
                        var conn = snap.Connections.FirstOrDefault(c => c.Pid == self && c.Threat != null && c.Remote.EndsWith(":" + port));
                        Assert.NotNull(conn);
                        Assert.Equal("Red", conn.Level);
                        Assert.Equal("C2", conn.Kind);
                        Assert.Contains("TestHVNC", conn.Summary);
                        Assert.Contains("https://example.test/ioc/1", conn.Reasons);
                        Assert.True(snap.KnownC2 >= 1);
                        Assert.Equal("Red", snap.Health);

                        var proc = snap.Processes.First(p => p.Pid == self);
                        Assert.Equal("Red", proc.Level);
                        Assert.Contains("TestHVNC", proc.Reasons);
                    }
                }
            }
            finally
            {
                listener.Stop();
                TestDirs.Delete(dir);
            }
        }

        [Fact]
        public void EngineLoadsIntelFromItsFolder()
        {
            var dir = TestDirs.New();
            try
            {
                File.WriteAllText(Path.Combine(dir, ThreatIntel.FileName),
                    "{\"format\":1,\"generated\":\"2026-11-30T04:23:00Z\",\"servers\":[{\"ip\":\"203.0.113.10\",\"port\":56001,\"confidence\":100}],\"domains\":[]}");
                var engine = new Engine(dir);
                var snap = engine.Scan();
                Assert.Equal(1, engine.Intel.ServerCount);
                Assert.Contains("1 servers", snap.IntelStatus);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    public class FileIntelTests
    {
        private const string H1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        private const string H2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        private const string H3 = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

        private static ThreatIntel Load(string files) => ThreatIntel.FromFiles(ThreatIntel.ParseFile(
            "{\"format\":1,\"generated\":\"2026-11-30T04:23:00Z\",\"servers\":[],\"domains\":[],\"files\":[" + files + "]}"));

        [Fact]
        public void MalwareIsRedAndCaseInsensitive()
        {
            var ti = Load("{\"sha256\":\"" + H1.ToLowerInvariant() + "\",\"family\":\"PureHVNC\",\"source\":\"MalwareBazaar\",\"kind\":\"malware\",\"confidence\":100}");
            var hit = ti.MatchFile(H1);
            Assert.Equal("Red", hit.Level);
            Assert.Contains("KNOWN MALWARE (PureHVNC)", hit.Describe());
            Assert.Equal(0, ti.DriverCount);
        }

        [Fact]
        public void DriverKindsGetTheirOwnLevels()
        {
            var ti = Load(
                "{\"sha256\":\"" + H1 + "\",\"name\":\"evil.sys\",\"kind\":\"malicious-driver\",\"confidence\":100}," +
                "{\"sha256\":\"" + H2 + "\",\"name\":\"old.sys\",\"kind\":\"vulnerable-driver\",\"confidence\":100}");
            Assert.Equal("Red", ti.MatchFile(H1).Level);
            Assert.Contains("MALICIOUS driver", ti.MatchFile(H1).Describe());
            Assert.Equal("Orange", ti.MatchFile(H2).Level);
            Assert.Contains("VULNERABLE driver", ti.MatchFile(H2).Describe());
            Assert.Equal(2, ti.DriverCount);
        }

        [Fact]
        public void MaliciousBeatsVulnerableForTheSameHash()
        {
            var ti = Load(
                "{\"sha256\":\"" + H1 + "\",\"kind\":\"vulnerable-driver\",\"confidence\":100}," +
                "{\"sha256\":\"" + H1 + "\",\"kind\":\"malicious-driver\",\"confidence\":80}");
            Assert.Equal("malicious-driver", ti.MatchFile(H1).Kind);
            Assert.Equal(1, ti.FileCount);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("1234")]
        [InlineData("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")]
        public void BadHashesNeverMatch(string h)
        {
            var ti = Load("{\"sha256\":\"" + H3 + "\",\"kind\":\"malware\",\"confidence\":100}");
            Assert.Null(ti.MatchFile(h));
        }

        [Fact]
        public void OldFilesWithoutAFilesListStillLoad()
        {
            var ti = ThreatIntel.FromFiles(ThreatIntel.ParseFile("{\"format\":1,\"servers\":[],\"domains\":[]}"));
            Assert.Equal(0, ti.FileCount);
            Assert.Null(ti.MatchFile(H1));
        }

        [Theory]
        [InlineData(@"\??\C:\Windows\system32\drivers\x.sys", @"C:\Windows\system32\drivers\x.sys")]
        [InlineData(@"C:\WINDOWS\system32\drivers\ACPI.sys", @"C:\WINDOWS\system32\drivers\ACPI.sys")]
        [InlineData("relative.sys", null)]
        [InlineData("", null)]
        public void DriverPathsAreNormalized(string input, string expected)
        {
            Assert.Equal(expected, Engine.NormalizeDriverPath(input));
        }

        [Fact]
        public void SystemRootPathsUseTheWindowsFolder()
        {
            var p = Engine.NormalizeDriverPath(@"\SystemRoot\System32\drivers\x.sys");
            Assert.Equal(Path.Combine(Environment.GetEnvironmentVariable("windir"), @"System32\drivers\x.sys"), p);
        }
    }

    /// End to end: a running program or a loaded driver whose fingerprint is on the list turns up in a full scan.
    public class EngineFileIntelTests
    {
        private static string Sha(string path)
        {
            using (var s = SHA256.Create())
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                return BitConverter.ToString(s.ComputeHash(f)).Replace("-", "");
        }

        private static string Intel(string hash, string kind, string name) =>
            "{\"format\":1,\"generated\":\"" + DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") + "\",\"servers\":[],\"domains\":[]," +
            "\"files\":[{\"sha256\":\"" + hash + "\",\"name\":\"" + name + "\",\"family\":\"TestFamily\",\"source\":\"unit test\"," +
            "\"kind\":\"" + kind + "\",\"confidence\":100,\"ref\":\"https://example.test/sample/1\"}]}";

        [Fact]
        public void RunningProgramOnTheMalwareListIsRed()
        {
            var me = Process.GetCurrentProcess();
            string exe = me.MainModule.FileName;   // the test host
            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                engine.SetIntel(ThreatIntel.FromFiles(ThreatIntel.ParseFile(Intel(Sha(exe), "malware", Path.GetFileName(exe)))));
                var snap = engine.Scan();
                var item = snap.Processes.First(p => p.Pid == me.Id);
                Assert.Equal("Red", item.Level);
                Assert.Contains("KNOWN MALWARE (TestFamily)", item.Reasons);
                Assert.Contains("https://example.test/sample/1", item.Reasons);
                Assert.NotNull(item.Threat);
                Assert.True(snap.KnownBadFiles >= 1);
                Assert.Equal("Red", snap.Health);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void LoadedDriverOnTheVulnerableListShowsAsOrangeDriverRow()
        {
            string driver = Engine.GetRunningDriverPaths().FirstOrDefault(p =>
            {
                try { using (File.OpenRead(p)) return true; } catch { return false; }
            });
            if (driver == null) return;   // no readable driver (unusual): nothing to test against

            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                engine.SetIntel(ThreatIntel.FromFiles(ThreatIntel.ParseFile(Intel(Sha(driver), "vulnerable-driver", Path.GetFileName(driver)))));
                var snap = engine.Scan();
                var row = snap.Processes.FirstOrDefault(p => p.Category == "Driver");
                Assert.NotNull(row);
                Assert.Equal("Orange", row.Level);
                Assert.Equal(driver, row.Path, StringComparer.OrdinalIgnoreCase);
                Assert.Contains("VULNERABLE driver", row.Summary);

                // switching the threat data off removes the row on the next scan
                engine.SetIntel(ThreatIntel.Empty);
                Assert.DoesNotContain(engine.Scan().Processes, p => p.Category == "Driver");
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    internal static class TestDirs
    {
        public static string New()
        {
            var d = Path.Combine(Path.GetTempPath(), "AntiHvncTests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(d);
            return d;
        }

        public static void Delete(string d) { try { Directory.Delete(d, true); } catch { } }

        public static string RepoRoot()
        {
            var d = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
            while (d != null && !File.Exists(Path.Combine(d.FullName, "AntiHVNC.sln"))) d = d.Parent;
            if (d == null) throw new DirectoryNotFoundException("AntiHVNC.sln not found above " + AppDomain.CurrentDomain.BaseDirectory);
            return d.FullName;
        }
    }
}
