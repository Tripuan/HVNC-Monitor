using System;
using System.IO;
using System.Security.Principal;
using Xunit;

namespace AntiHvnc.Tests
{
    public class FirewallTests
    {
        private static bool IsAdmin()
        {
            using (var id = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>A program path that does not exist, so a test rule can never affect a real program.</summary>
        private static string FakeProgram() => @"C:\HvncMonitorTest\" + Guid.NewGuid().ToString("N") + @"\nothing.exe";

        /// <summary>Firewall usable for a real rule test: Administrator, and the firewall can be read.</summary>
        private static bool CanChangeFirewall() => IsAdmin() && Firewall.List(out string e) != null && e == null;

        [Fact]
        public void RuleNameIsReadableAndUniquePerPath()
        {
            string a = Firewall.RuleName(@"C:\Users\x\AppData\Roaming\upd\loader.exe");
            Assert.StartsWith("HVNC Monitor - block loader.exe (", a);
            string Id(string n) => n.Substring(n.LastIndexOf('('));
            Assert.Equal(Id(a), Id(Firewall.RuleName(@"c:\users\X\appdata\roaming\UPD\LOADER.EXE")));   // Windows paths ignore case
            Assert.NotEqual(a, Firewall.RuleName(@"C:\Temp\loader.exe"));
        }

        [Fact]
        public void ListingDoesNotThrow() => Assert.NotNull(Firewall.List());

        [Fact]
        public void RulesOfOtherProgramsAreNeverRemoved() =>
            Assert.Null(Firewall.Remove("Some rule that HVNC Monitor did not create"));   // not in our group: nothing happens

        [Fact]
        public void NothingToBlockWithoutAPath() => Assert.NotNull(Firewall.Block(null));

        [Fact]
        public void WithoutAdministratorNothingIsCreated()
        {
            if (IsAdmin()) return;
            string path = FakeProgram();
            Assert.NotNull(Firewall.Block(path));
            Assert.False(Firewall.IsBlocked(path));
        }

        [Fact]
        public void BlockAndUnblockAsAdministrator()
        {
            if (!CanChangeFirewall()) return;   // runs on CI (Administrator)
            string path = FakeProgram();
            try
            {
                Assert.Null(Firewall.Block(path));
                Assert.True(Firewall.IsBlocked(path));
                Assert.Null(Firewall.Block(path));   // blocking twice keeps one rule
                Assert.Single(Firewall.List(), r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase));
                Assert.Null(Firewall.Unblock(path));
                Assert.False(Firewall.IsBlocked(path));
            }
            finally { Firewall.Unblock(path); }
        }

        [Fact]
        public void ARuleOfAnotherGroupWithTheSameNameIsNeverTouched()
        {
            if (!CanChangeFirewall()) return;   // runs on CI (Administrator)
            string path = FakeProgram();
            string name = Firewall.RuleName(path);
            dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            try
            {
                // someone else's rule that happens to use our name
                dynamic foreign = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
                foreign.Name = name; foreign.ApplicationName = path; foreign.Grouping = "HvncMonitorTest-Foreign";
                foreign.Direction = 2; foreign.Action = 0; foreign.Enabled = false;
                policy.Rules.Add(foreign);

                Assert.Contains("did not create", Firewall.Block(path));
                Assert.False(Firewall.IsBlocked(path));
                Assert.Null(Firewall.Remove(name));   // not ours: nothing happens
                Assert.True(RuleExists(policy, name));
            }
            finally { try { policy.Rules.Remove(name); } catch (Exception) { } }
        }

        private static bool RuleExists(dynamic policy, string name)
        {
            foreach (dynamic r in policy.Rules) if ((string)r.Name == name) return true;
            return false;
        }

        [Fact]
        public void UserActionsAreLogged()
        {
            var dir = TestDirs.New();
            try
            {
                var engine = new Engine(dir);
                engine.LogAction("Blocked the network of test.exe");
                Assert.Contains("[ACTION    ] Blocked the network of test.exe", File.ReadAllText(Directory.GetFiles(engine.LogDir, "hvnc-*.log")[0]));
            }
            finally { TestDirs.Delete(dir); }
        }
    }
}
