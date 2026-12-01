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
