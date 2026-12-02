using System;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using Xunit;

namespace AntiHvnc.Tests
{
    public class PeHeaderTests
    {
        private static byte[] Header(int lfanew, string sig = "PE\0\0")
        {
            var b = new byte[0x400];
            b[0] = (byte)'M'; b[1] = (byte)'Z';
            BitConverter.GetBytes(lfanew).CopyTo(b, 0x3C);
            for (int i = 0; i < 4; i++) b[lfanew + i] = (byte)sig[i];
            return b;
        }

        [Fact] public void RealHeaderIsRecognised() => Assert.True(Native.LooksLikePeHeader(Header(0x80), 0x400));
        [Fact] public void MissingPeSignatureIsNotAHeader() => Assert.False(Native.LooksLikePeHeader(Header(0x80, "XX\0\0"), 0x400));
        [Fact] public void OffsetOutsideTheBufferIsNotAHeader() => Assert.False(Native.LooksLikePeHeader(Header(0x80), 0x60));
        [Fact] public void JunkIsNotAHeader() => Assert.False(Native.LooksLikePeHeader(new byte[0x400], 0x400));

        [Theory]
        [InlineData(0x10u, true)]     // execute
        [InlineData(0x20u, true)]     // execute+read
        [InlineData(0x40u, true)]     // execute+read+write
        [InlineData(0x140u, true)]    // with PAGE_GUARD bit (the walker skips guard pages separately)
        [InlineData(0x04u, false)]    // read+write
        [InlineData(0x02u, false)]    // read
        public void ExecutableProtections(uint protect, bool expected) => Assert.Equal(expected, Native.IsExecutable(protect));

        [Fact]
        public void ReasonsNameTheProcessAndCapAtThree()
        {
            var imgs = Enumerable.Range(1, 5).Select(i => new Native.HiddenImage { Address = 0x10000 * i, ExecutableBytes = 65536, Protection = "execute+read+WRITE" }).ToList();
            var lines = Engine.HiddenImageReasons("msedge.exe", imgs).ToList();
            Assert.Equal(4, lines.Count);
            Assert.Contains("inside msedge.exe", lines[0]);
            Assert.Contains("0x10000", lines[0]);
            Assert.Contains("64 KB", lines[0]);
            Assert.Contains("2 more", lines[3]);
        }
    }

    /// Real memory in THIS test process: a fake "injected" image must be found, plain executable memory must not.
    public class HiddenImageLiveTests
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualFree(IntPtr lpAddress, UIntPtr dwSize, uint dwFreeType);

        private const uint MEM_COMMIT_RESERVE = 0x3000, MEM_RELEASE = 0x8000, PAGE_EXECUTE_READWRITE = 0x40;

        private static IntPtr Alloc(bool withPeHeader)
        {
            IntPtr mem = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x10000, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE);
            Assert.NotEqual(IntPtr.Zero, mem);
            var page = new byte[0x1000];
            if (withPeHeader)   // copy this process's own header: a real, valid PE header, nothing executed
                Marshal.Copy(Process.GetCurrentProcess().MainModule.BaseAddress, page, 0, page.Length);
            else
                for (int i = 0; i < page.Length; i++) page[i] = 0xC3;   // looks like code (RET), no header - like JIT output
            Marshal.Copy(page, 0, mem, page.Length);
            return mem;
        }

        [Fact]
        public void ThisDotNetProcessHasNoHiddenImagesOfItsOwn()
        {
            // the CLR's JIT code is executable private memory, but without a PE header: must not be reported
            var found = Native.FindHiddenImages(Process.GetCurrentProcess().Id, out string error);
            Assert.Null(error);
            Assert.Empty(found);
        }

        [Fact]
        public void InjectedImageIsFoundAndPlainExecutableMemoryIsNot()
        {
            IntPtr withHeader = Alloc(true), plain = Alloc(false);
            try
            {
                var found = Native.FindHiddenImages(Process.GetCurrentProcess().Id, out string error);
                Assert.Null(error);
                var hit = Assert.Single(found);
                Assert.Equal(withHeader.ToInt64(), hit.Address);
                Assert.Equal(0x10000, hit.ExecutableBytes);
                Assert.Contains("WRITE", hit.Protection);
                Assert.DoesNotContain(found, f => f.Address == plain.ToInt64());
            }
            finally
            {
                VirtualFree(withHeader, UIntPtr.Zero, MEM_RELEASE);
                VirtualFree(plain, UIntPtr.Zero, MEM_RELEASE);
            }
        }

        [Fact]
        public void UnopenableProcessGivesAnErrorNotAnException()
        {
            var found = Native.FindHiddenImages(4, out string error);   // the System process
            Assert.Empty(found);
            Assert.NotNull(error);
        }
    }
}
