using System;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using Xunit;

namespace AntiHvnc.Tests
{
    public class AppSettingsTests
    {
        [Fact]
        public void MissingFileGivesDefaults()
        {
            var dir = TestDirs.New();
            try
            {
                var s = AppSettings.Load(dir);
                Assert.True(s.NotifyRed);
                Assert.False(s.NotifyOrange);
                Assert.True(s.KeepRunningInTray);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void SaveAndLoadRoundTrip()
        {
            var dir = TestDirs.New();
            try
            {
                new AppSettings { NotifyRed = false, NotifyOrange = true, KeepRunningInTray = false }.Save(dir);
                var s = AppSettings.Load(dir);
                Assert.False(s.NotifyRed);
                Assert.True(s.NotifyOrange);
                Assert.False(s.KeepRunningInTray);
                new AppSettings().Save(dir);   // overwrite an existing file
                Assert.True(AppSettings.Load(dir).NotifyRed);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void FieldsMissingFromTheFileKeepTheirDefaults()
        {
            var dir = TestDirs.New();
            try
            {
                File.WriteAllText(Path.Combine(dir, AppSettings.FileName), "{\"notifyOrange\":true}");
                var s = AppSettings.Load(dir);
                Assert.True(s.NotifyOrange);
                Assert.True(s.NotifyRed);          // not in the file: default, not false
                Assert.True(s.KeepRunningInTray);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void DamagedFileGivesDefaults()
        {
            var dir = TestDirs.New();
            try
            {
                File.WriteAllText(Path.Combine(dir, AppSettings.FileName), "{ not json");
                Assert.True(AppSettings.Load(dir).NotifyRed);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    public class StartupTaskTests
    {
        private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

        [Fact]
        public void TaskStartsThisExeHiddenAtLogonAsAdministratorAndNeverStops()
        {
            const string exe = @"C:\Tools\R&D 'test'\AntiHVNC.exe";
            var x = XDocument.Parse(StartupTask.BuildXml(exe, @"PC\someone"));
            Assert.Equal(exe, x.Descendants(Ns + "Command").Single().Value);           // & and ' are escaped and survive
            Assert.Equal("--background", x.Descendants(Ns + "Arguments").Single().Value);
            Assert.Equal(@"C:\Tools\R&D 'test'", x.Descendants(Ns + "WorkingDirectory").Single().Value);
            Assert.Equal(@"PC\someone", x.Descendants(Ns + "LogonTrigger").Single().Element(Ns + "UserId").Value);
            Assert.Equal("HighestAvailable", x.Descendants(Ns + "RunLevel").Single().Value);
            Assert.Equal("PT0S", x.Descendants(Ns + "ExecutionTimeLimit").Single().Value);
            Assert.Equal("false", x.Descendants(Ns + "DisallowStartIfOnBatteries").Single().Value);
            Assert.Equal("false", x.Descendants(Ns + "StopIfGoingOnBatteries").Single().Value);
        }

        [Fact]
        public void NonElevatedVariantUsesLeastPrivilege()
        {
            var x = XDocument.Parse(StartupTask.BuildXml(@"C:\a\AntiHVNC.exe", @"PC\u", runElevated: false));
            Assert.Equal("LeastPrivilege", x.Descendants(Ns + "RunLevel").Single().Value);
        }

        [Theory]
        [InlineData("<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\x\\AntiHVNC.exe</Command></Exec></Actions></Task>", @"C:\x\AntiHVNC.exe")]
        [InlineData("<Task><Actions><Exec><Command>\"C:\\With Space\\AntiHVNC.exe\"</Command></Exec></Actions></Task>", @"C:\With Space\AntiHVNC.exe")]
        [InlineData("not xml", null)]
        [InlineData("", null)]
        public void CommandIsReadBackFromATaskDefinition(string xml, string expected)
        {
            Assert.Equal(expected, StartupTask.ParseCommand(xml));
        }

        [Fact]
        public void BuiltXmlParsesBack()
        {
            Assert.Equal(@"C:\a b\AntiHVNC.exe", StartupTask.ParseCommand(StartupTask.BuildXml(@"C:\a b\AntiHVNC.exe", @"PC\u")));
        }

        /// Creates, reads back and deletes a real (non-elevated, uniquely named) task, to prove Task Scheduler accepts
        /// the definition. It changes the machine briefly, so it only runs when HVNC_TEST_SCHEDULED_TASK=1 (CI sets it).
        [Fact]
        public void TaskSchedulerAcceptsTheDefinition()
        {
            if (Environment.GetEnvironmentVariable("HVNC_TEST_SCHEDULED_TASK") != "1") return;
            string name = "HVNC Monitor test " + Guid.NewGuid().ToString("N").Substring(0, 8);
            string exe = Path.Combine(Path.GetTempPath(), "AntiHVNC.exe");
            try
            {
                StartupTask.Register(exe, name, runElevated: false);
                Assert.Equal(exe, StartupTask.RegisteredCommand(name), StringComparer.OrdinalIgnoreCase);
            }
            finally
            {
                StartupTask.Unregister(name);
            }
            Assert.Null(StartupTask.RegisteredCommand(name));
        }
    }

    public class SingleInstanceTests
    {
        private static string UniqueName() => @"Local\HVNC-Monitor-test-" + Guid.NewGuid().ToString("N");

        [Fact]
        public void SecondCopyOnAnotherThreadIsRefusedUntilTheFirstReleases()
        {
            string name = UniqueName();
            using (var first = new SingleInstance(name))
            {
                Assert.True(first.TryAcquire(TimeSpan.Zero));
                bool second = true, afterRelease = false;
                var t = new System.Threading.Thread(() =>
                {
                    using (var other = new SingleInstance(name))
                    {
                        second = other.TryAcquire(TimeSpan.FromMilliseconds(200));
                        System.Threading.Thread.Sleep(10);
                    }
                });
                t.Start(); t.Join();
                Assert.False(second);

                first.Release();
                var t2 = new System.Threading.Thread(() =>
                {
                    using (var other = new SingleInstance(name)) afterRelease = other.TryAcquire(TimeSpan.FromSeconds(1));
                });
                t2.Start(); t2.Join();
                Assert.True(afterRelease);
            }
        }

        [Fact]
        public void ObjectsAreOpenToTheCurrentUser()
        {
            // an elevated monitor creates them; a normal-rights second start must still be able to open them
            string sddl = SingleInstance.Sddl();
            string user;
            using (var id = System.Security.Principal.WindowsIdentity.GetCurrent()) user = id.User.Value;
            Assert.Contains("(A;;GA;;;" + user + ")", sddl);
            var sec = new System.Security.AccessControl.MutexSecurity();
            sec.SetSecurityDescriptorSddlForm(sddl);   // valid SDDL
        }
    }

    public class StartupFolderSafetyTests
    {
        [Fact]
        public void ProgramFilesAndWindowsAreProtectedEverythingElseIsNot()
        {
            string pf = Environment.GetEnvironmentVariable("ProgramFiles");
            Assert.False(StartupTask.IsInUserWritableFolder(Path.Combine(pf, @"HVNC Monitor\AntiHVNC.exe")));
            Assert.False(StartupTask.IsInUserWritableFolder(Path.Combine(Environment.GetEnvironmentVariable("windir"), @"x\AntiHVNC.exe")));
            Assert.True(StartupTask.IsInUserWritableFolder(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "AntiHVNC.exe")));
            Assert.True(StartupTask.IsInUserWritableFolder(pf + @" Evil\AntiHVNC.exe"));   // "Program Files Evil" is not Program Files
        }

        [Fact]
        public void TaskFileFolderIsOnlyForAdministratorsAndSystem()
        {
            var sec = StartupTask.AdminOnly();
            Assert.True(sec.AreAccessRulesProtected);
            var rules = sec.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier))
                           .Cast<System.Security.AccessControl.FileSystemAccessRule>()
                           .Select(r => ((System.Security.Principal.SecurityIdentifier)r.IdentityReference).Value).OrderBy(v => v).ToArray();
            Assert.Equal(new[] { "S-1-5-18", "S-1-5-32-544" }, rules);
        }
    }

    public class SettingsPageTests
    {
        [Fact]
        public void IntervalDefaultsToThreeAndRoundTrips()
        {
            var dir = TestDirs.New();
            try
            {
                Assert.Equal(3, AppSettings.Load(dir).IntervalClamped);
                new AppSettings { ScanIntervalSeconds = 10 }.Save(dir);
                Assert.Equal(10, AppSettings.Load(dir).IntervalClamped);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Theory]
        [InlineData(0, 1)]
        [InlineData(-5, 1)]
        [InlineData(999, 60)]
        [InlineData(15, 15)]
        public void HandEditedIntervalIsClamped(int stored, int effective)
        {
            Assert.Equal(effective, new AppSettings { ScanIntervalSeconds = stored }.IntervalClamped);
        }

        [Fact]
        public void IntervalOptionOverridesSettingsAndSurvivesTheElevatedRestart()
        {
            var given = Options.Parse(new[] { "--interval", "7" });
            Assert.True(given.IntervalSet);
            Assert.Equal("--no-elevate --interval 7", given.ToArgs());

            var notGiven = Options.Parse(new string[0]);
            Assert.False(notGiven.IntervalSet);
            Assert.Equal("--no-elevate", notGiven.ToArgs());   // the restarted copy then uses Settings

            Assert.False(Options.Parse(new[] { "--interval", "abc" }).IntervalSet);
        }

        [Fact]
        public void TrustedListShowsWhetherEachFileStillMatches()
        {
            var dir = TestDirs.New();
            try
            {
                string same = Path.Combine(dir, "same.exe"), changed = Path.Combine(dir, "changed.exe"), gone = Path.Combine(dir, "gone.exe");
                File.WriteAllText(same, "same");
                File.WriteAllText(changed, "before");
                File.WriteAllText(gone, "x");
                var engine = new Engine(dir);
                engine.AddUserTrust(same);
                engine.AddUserTrust(changed);
                engine.AddUserTrust(gone);
                File.WriteAllText(changed, "after");
                File.Delete(gone);

                var list = engine.ListUserTrust().ToDictionary(t => Path.GetFileName(t.Path));
                Assert.True(list["same.exe"].Matches);
                Assert.Contains("unchanged", list["same.exe"].Status);
                Assert.False(list["changed.exe"].Matches);
                Assert.Contains("CHANGED", list["changed.exe"].Status);
                Assert.False(list["gone.exe"].Matches);
                Assert.Contains("not found", list["gone.exe"].Status);

                engine.RemoveUserTrust(changed);
                Assert.Equal(2, engine.ListUserTrust().Count);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void EmptyOrMissingTrustFileGivesAnEmptyList()
        {
            var dir = TestDirs.New();
            try
            {
                Assert.Empty(new Engine(dir).ListUserTrust(out string err));
                Assert.Null(err);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Theory]
        [InlineData("{ broken", true)]
        [InlineData("garbage", true)]
        [InlineData("{}", false)]
        [InlineData("{\r\n}\r\n", false)]
        [InlineData("", false)]
        public void DamagedTrustFileIsReportedNotShownAsEmpty(string content, bool damaged)
        {
            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                File.WriteAllText(engine.TrustFile, content);
                Assert.Empty(engine.ListUserTrust(out string err));
                Assert.Equal(damaged, err != null);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void TrustFileIsWrittenAtomicallyAndLeavesNoTempFile()
        {
            var dir = TestDirs.New();
            try
            {
                var f = Path.Combine(dir, "a.exe");
                File.WriteAllText(f, "a");
                var engine = new Engine(dir);
                engine.AddUserTrust(f);
                engine.AddUserTrust(f);   // second write replaces the existing file
                Assert.Single(engine.ListUserTrust());
                Assert.False(File.Exists(engine.TrustFile + ".tmp"));
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void OldSettingsFileWithoutIntervalGetsTheDefault()
        {
            var dir = TestDirs.New();
            try
            {
                File.WriteAllText(Path.Combine(dir, AppSettings.FileName), "{\"notifyRed\":true,\"notifyOrange\":false,\"keepRunningInTray\":true}");
                Assert.Equal(AppSettings.DefaultInterval, AppSettings.Load(dir).IntervalClamped);
            }
            finally { TestDirs.Delete(dir); }
        }

        // Settings -> Save with the Start with Windows box: (ticked, task points here, any task) -> what to do
        [Theory]
        [InlineData(true, true, true, "None")]          // already on for this copy: leave it (regression found in review)
        [InlineData(true, false, false, "Register")]    // turn on
        [InlineData(true, false, true, "Register")]     // task made for another copy: re-point it here
        [InlineData(false, true, true, "Unregister")]   // turn off
        [InlineData(false, false, true, "Unregister")]  // box off, task for another copy: remove it
        [InlineData(false, false, false, "None")]       // nothing to do
        public void StartWithWindowsSaveDoesTheRightThing(bool want, bool pointsHere, bool anyTask, string expected)
        {
            Assert.Equal(expected, StartupTask.Decide(want, pointsHere, anyTask).ToString());
        }
    }

    public class AutoIntelUpdateTests
    {
        private static readonly DateTime Now = new DateTime(2026, 12, 2, 12, 0, 0, DateTimeKind.Utc);

        [Theory]
        // enabled, data age (h, -1 = no data), last attempt (h ago, -1 = never), expected
        [InlineData(false, -1, -1, false)]   // off: never, even without data
        [InlineData(false, 72, -1, false)]
        [InlineData(true, -1, -1, true)]     // on, no data yet
        [InlineData(true, 30, -1, true)]     // on, data older than a day
        [InlineData(true, 5, -1, false)]     // fresh data
        [InlineData(true, 23, -1, false)]
        [InlineData(true, 24, -1, true)]
        [InlineData(true, 30, 2, false)]     // tried 2 h ago (maybe the server had nothing newer): wait
        [InlineData(true, 30, 6, true)]      // 6 h later: try again
        [InlineData(true, -1, 1, false)]     // no data, but a try just failed: wait before retrying
        public void DownloadsOnlyWhenOnStaleAndNotTriedRecently(bool enabled, int ageHours, int lastHoursAgo, bool expected)
        {
            DateTime? generated = ageHours < 0 ? (DateTime?)null : Now.AddHours(-ageHours);
            DateTime? last = lastHoursAgo < 0 ? (DateTime?)null : Now.AddHours(-lastHoursAgo);
            Assert.Equal(expected, ThreatIntel.ShouldAutoUpdate(Now, enabled, generated, last));
        }

        [Fact]
        public void AutomaticUpdateIsOffByDefaultAndRoundTrips()
        {
            var dir = TestDirs.New();
            try
            {
                Assert.False(AppSettings.Load(dir).AutoUpdateThreatData);
                new AppSettings { AutoUpdateThreatData = true }.Save(dir);
                Assert.True(AppSettings.Load(dir).AutoUpdateThreatData);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void ScreenStreamingCheckIsOffByDefaultAndRoundTrips()
        {
            var dir = TestDirs.New();
            try
            {
                Assert.False(AppSettings.Load(dir).WatchUploads);   // it changes system state a little: only when the user chooses it
                new AppSettings { WatchUploads = true }.Save(dir);
                Assert.True(AppSettings.Load(dir).WatchUploads);
            }
            finally { TestDirs.Delete(dir); }
        }

        [Fact]
        public void CloneAndCopyFromCarryEveryValue()
        {
            var a = new AppSettings { NotifyRed = false, NotifyOrange = true, KeepRunningInTray = false, AutoUpdateThreatData = true, WatchUploads = true, ScanIntervalSeconds = 30 };
            var b = new AppSettings();
            b.CopyFrom(a.Clone());
            Assert.False(b.NotifyRed);
            Assert.True(b.NotifyOrange);
            Assert.False(b.KeepRunningInTray);
            Assert.True(b.AutoUpdateThreatData);
            Assert.Equal(30, b.ScanIntervalSeconds);
            // every serialized field is covered by CopyFrom (fails when a new setting is added but not copied)
            var fields = typeof(AppSettings).GetFields().Where(f => f.IsDefined(typeof(System.Runtime.Serialization.DataMemberAttribute), false));
            foreach (var f in fields) Assert.Equal(f.GetValue(a), f.GetValue(b));
        }

        [Fact]
        public void UpdateLogGetsOneLinePerCall()
        {
            var dir = TestDirs.New();
            try
            {
                ThreatIntel.LogUpdate(Path.Combine(dir, "logs"), "automatic: first");
                ThreatIntel.LogUpdate(Path.Combine(dir, "logs"), "manual: second");
                var lines = File.ReadAllLines(Path.Combine(dir, "logs", "intel-update.log"));
                Assert.Equal(2, lines.Length);
                Assert.EndsWith("automatic: first", lines[0]);
                Assert.EndsWith("manual: second", lines[1]);
            }
            finally { TestDirs.Delete(dir); }
        }
    }

    public class BackgroundOptionTests
    {
        [Fact]
        public void BackgroundFlagIsParsed()
        {
            Assert.True(Options.Parse(new[] { "--background" }).Background);
            Assert.False(Options.Parse(new string[0]).Background);
        }
    }
}
