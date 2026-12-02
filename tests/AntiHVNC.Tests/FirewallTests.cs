using System;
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
        public void BlockAndUnblockOrAskForAdministrator()
        {
            // a program path that does not exist: the rule can never affect a real program
            string path = @"C:\HvncMonitorTest\" + Guid.NewGuid().ToString("N") + @"\nothing.exe";
            string error = Firewall.Block(path);
            try
            {
                if (!IsAdmin())
                {
                    Assert.Contains("Administrator", error);
                    Assert.False(Firewall.IsBlocked(path));
                    return;
                }
                Assert.Null(error);
                Assert.True(Firewall.IsBlocked(path));
                Assert.Null(Firewall.Block(path));   // blocking twice keeps one rule
                Assert.Single(Firewall.List(), r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                Firewall.Unblock(path);
            }
            Assert.False(Firewall.IsBlocked(path));
        }

        [Fact]
        public void NothingToBlockWithoutAPath() => Assert.NotNull(Firewall.Block(null));
    }
}
