using System.Linq;
using Xunit;

namespace AntiHvnc.Tests
{
    public class RedAlertGuideTests
    {
        private static Item Proc() => new Item { Category = "Process", Level = "Red", Process = "svchost.exe", Pid = 4242, Summary = "masquerading" };

        [Fact]
        public void EveryGuideHasTheCoreStepsInOrder()
        {
            foreach (var item in new[] { null, Proc(),
                     new Item { Category = "Desktop", Level = "Red", Process = "HvncSimDesktop" },
                     new Item { Category = "Connection", Level = "Red", Process = "rat.exe", Pid = 77, Remote = "203.0.113.10:56001" },
                     new Item { Category = "Driver", Level = "Red", Process = "evil.sys" } })
            {
                var titles = RedAlertSteps.Build(item).Select(s => s.Title).ToList();
                int Idx(string part) => titles.FindIndex(t => t.Contains(part));
                Assert.True(Idx("sensitive") == 0, "first: stop using the PC for sensitive things");
                Assert.True(Idx("disconnect") > Idx("sensitive"));
                Assert.True(Idx("evidence") > Idx("disconnect"), "evidence is saved before anything is ended");
                Assert.True(Idx("Scan") > Idx("evidence"));
                Assert.True(Idx("ANOTHER device") > Idx("Scan"));
                Assert.True(Idx("not sure") == titles.Count - 1);
            }
        }

        [Fact]
        public void ProgramGetsAnEndButtonWithItsName()
        {
            var stop = RedAlertSteps.Build(Proc()).Single(s => s.Title == "Stop the program");
            Assert.Contains("svchost.exe (PID 4242)", stop.Text);
            Assert.Contains(stop.Buttons, b => b.Value == GuideAction.EndProcess);
        }

        [Fact]
        public void ConnectionHeadlineNamesTheRemoteEnd()
        {
            var item = new Item { Category = "Connection", Level = "Red", Process = "rat.exe", Pid = 77, Remote = "203.0.113.10:56001", Summary = "Port 56001 is used by PureRAT" };
            Assert.Contains("203.0.113.10:56001", RedAlertSteps.Headline(item));
            Assert.Contains(RedAlertSteps.Build(item), s => s.Buttons.Any(b => b.Value == GuideAction.EndProcess));
        }

        [Fact]
        public void HiddenDesktopAndDriverGetNoEndButton()
        {
            var desk = RedAlertSteps.Build(new Item { Category = "Desktop", Level = "Red", Process = "HvncSimDesktop" });
            Assert.DoesNotContain(desk, s => s.Buttons.Any(b => b.Value == GuideAction.EndProcess));
            Assert.Contains(desk, s => s.Text.Contains("HvncSimDesktop"));

            var drv = RedAlertSteps.Build(new Item { Category = "Driver", Level = "Red", Process = "evil.sys" });
            Assert.DoesNotContain(drv, s => s.Buttons.Any(b => b.Value == GuideAction.EndProcess));
            Assert.Contains(drv, s => s.Text.Contains("cannot be ended"));
        }

        [Theory]
        [InlineData("svchost", @"C:\Temp\HvncSim\svchost.exe", true)]          // same program
        [InlineData("SVCHOST", @"c:\temp\hvncsim\SVCHOST.EXE", true)]          // case does not matter
        [InlineData("svchost", null, true)]                                     // path unreadable: the name must do
        [InlineData("notepad", @"C:\Windows\notepad.exe", false)]              // PID reused by another program
        [InlineData("svchost", @"C:\Windows\System32\svchost.exe", false)]     // same name, different file
        public void EndProcessOnlyEndsTheProgramTheRowDescribes(string runningName, string runningPath, bool expected)
        {
            var row = new Item { Category = "Process", Level = "Red", Process = "svchost.exe", Pid = 4242, Path = @"C:\Temp\HvncSim\svchost.exe" };
            Assert.Equal(expected, Engine.IsSameProgram(runningName, runningPath, row));
        }

        [Fact]
        public void GuideTextCoversWorkPcsOfflineScansAndSafeBackups()
        {
            string all = string.Join(" ", RedAlertSteps.Build(Proc()).Select(s => s.Text));
            Assert.Contains("IT or security contact", all);
            Assert.Contains("Don't restart", all);
            Assert.Contains("older definitions", all);
            Assert.Contains("not programs or scripts", all);
        }

        [Fact]
        public void SystemProcessesAndTheGeneralGuideHaveNoEndButton()
        {
            Assert.DoesNotContain(RedAlertSteps.Build(null), s => s.Buttons.Any(b => b.Value == GuideAction.EndProcess));
            var kernel = new Item { Category = "Process", Level = "Red", Process = "System", Pid = 4 };
            Assert.DoesNotContain(RedAlertSteps.Build(kernel), s => s.Buttons.Any(b => b.Value == GuideAction.EndProcess));
            Assert.Contains("suspicious activity", RedAlertSteps.Headline(null));
        }
    }
}
