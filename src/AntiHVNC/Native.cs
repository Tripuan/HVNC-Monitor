using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AntiHvnc
{
    /// <summary>Win32 calls used by the engine. Read-only: nothing here changes system state.</summary>
    internal static class Native
    {
        // =====================================================================
        // Desktops (CreateDesktop / SetThreadDesktop detection)
        // =====================================================================
        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool EnumDesktopProc(string lpszDesktop, IntPtr lParam);

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetProcessWindowStation();   // must not be closed

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "EnumDesktopsW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumDesktops(IntPtr hwinsta, EnumDesktopProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "OpenDesktopW")]
        private static extern SafeDesktopHandle OpenDesktop(string lpszDesktop, uint dwFlags,
            [MarshalAs(UnmanagedType.Bool)] bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnumDesktopWindows(SafeDesktopHandle hDesktop, EnumWindowsProc lpfn, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        internal sealed class SafeDesktopHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private SafeDesktopHandle() : base(true) { }
            protected override bool ReleaseHandle() => CloseDesktop(handle);
        }

        public static List<string> GetDesktops()
        {
            var list = new List<string>();
            EnumDesktopProc cb = (name, l) => { list.Add(name); return true; };
            EnumDesktops(GetProcessWindowStation(), cb, IntPtr.Zero);
            GC.KeepAlive(cb);
            return list;
        }

        /// <summary>PID -> number of top-level windows on the desktop. null = desktop could not be opened.</summary>
        public static Dictionary<int, int> GetDesktopWindowOwners(string desktop)
        {
            const uint DESKTOP_READOBJECTS = 0x0001, DESKTOP_ENUMERATE = 0x0040;
            using (var h = OpenDesktop(desktop, 0, false, DESKTOP_READOBJECTS | DESKTOP_ENUMERATE))
            {
                if (h.IsInvalid) return null;
                var owners = new Dictionary<int, int>();
                EnumWindowsProc cb = (hwnd, l) =>
                {
                    GetWindowThreadProcessId(hwnd, out uint pid);
                    owners.TryGetValue((int)pid, out int c);
                    owners[(int)pid] = c + 1;
                    return true;
                };
                EnumDesktopWindows(h, cb, IntPtr.Zero);
                GC.KeepAlive(cb);
                return owners;
            }
        }

        // =====================================================================
        // Processes (Toolhelp + QueryFullProcessImageName + command line)
        // =====================================================================
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeFileHandle CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Process32FirstW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32First(SafeFileHandle hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "Process32NextW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32Next(SafeFileHandle hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern SafeProcessHandle OpenProcess(uint dwDesiredAccess,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageName(SafeProcessHandle hProcess, uint dwFlags,
            [Out] char[] lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(SafeProcessHandle hProcess, out long creation, out long exit,
            out long kernel, out long user);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(SafeProcessHandle hProcess, int infoClass,
            IntPtr info, int infoLength, out int returnLength);

        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        public sealed class RawProcess
        {
            public int Pid, ParentPid;
            public string Name, Path, CommandLine;
            public long Created;   // FILETIME, 0 = unknown
        }

        public static List<RawProcess> GetProcesses()
        {
            var list = ListProcesses();
            foreach (var p in list) FillDetails(p);
            return list;
        }

        /// <summary>PID, parent PID and file name of every process - a single Toolhelp snapshot, cheap enough to
        /// call several times a second (used by the process-start watcher).</summary>
        public static List<RawProcess> ListProcesses()
        {
            var list = new List<RawProcess>();
            using (var snap = CreateToolhelp32Snapshot(0x2 /*TH32CS_SNAPPROCESS*/, 0))
            {
                if (snap.IsInvalid) return list;
                var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
                if (!Process32First(snap, ref e)) return list;
                do
                {
                    list.Add(new RawProcess { Pid = (int)e.th32ProcessID, ParentPid = (int)e.th32ParentProcessID, Name = e.szExeFile });
                } while (Process32Next(snap, ref e));
            }
            return list;
        }

        /// <summary>Adds path, start time and command line to <paramref name="p"/>. Leaves them null / 0 when the
        /// process is protected or has already exited.</summary>
        public static void FillDetails(RawProcess p)
        {
            if (p.Pid == 0 || p.Pid == 4) return;
            using (var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p.Pid))
            {
                if (h.IsInvalid) return;
                var buf = new char[32768];
                uint size = (uint)buf.Length;
                if (QueryFullProcessImageName(h, 0, buf, ref size)) p.Path = new string(buf, 0, (int)size);
                if (GetProcessTimes(h, out long c, out _, out _, out _)) p.Created = c;
                p.CommandLine = ReadCommandLine(h);
            }
        }

        private static string ReadCommandLine(SafeProcessHandle h)
        {
            const int ProcessCommandLineInformation = 60;   // Windows 8.1+
            int len = 1024;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                IntPtr buf = Marshal.AllocHGlobal(len);
                try
                {
                    int st = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, len, out int ret);
                    if (st == unchecked((int)0xC0000004) /*STATUS_INFO_LENGTH_MISMATCH*/ && ret > len) { len = ret; continue; }
                    if (st != 0) return null;
                    // UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; }
                    int bytes = (ushort)Marshal.ReadInt16(buf, 0);
                    IntPtr text = Marshal.ReadIntPtr(buf, IntPtr.Size);
                    if (text == IntPtr.Zero || bytes == 0) return null;
                    return Marshal.PtrToStringUni(text, bytes / 2);
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return null;
        }

        // =====================================================================
        // Injected code in memory (reflective DLL injection / manual mapping)
        // =====================================================================
        // MEMORY_BASIC_INFORMATION (winnt.h). x64 layout: 2 pointers, DWORD AllocationProtect, WORD PartitionId
        // (+2 padding), SIZE_T RegionSize, DWORD State, DWORD Protect, DWORD Type (+4 padding) = 48 bytes.
        // x64 ONLY: PartitionId exists only in the _WIN64 struct. Both projects build PlatformTarget x64.
        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public ushort PartitionId;
            public UIntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        // SIZE_T VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern UIntPtr VirtualQueryEx(SafeProcessHandle hProcess, IntPtr lpAddress,
            out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

        // BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesRead)
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadProcessMemory(SafeProcessHandle hProcess, IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesRead);

        private const uint PROCESS_QUERY_INFORMATION = 0x0400, PROCESS_VM_READ = 0x0010;
        private const uint MEM_COMMIT = 0x1000, MEM_PRIVATE = 0x20000, MEM_MAPPED = 0x40000;
        private const uint PAGE_EXECUTE = 0x10, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40, PAGE_EXECUTE_WRITECOPY = 0x80;
        private const uint PAGE_GUARD = 0x100, PAGE_NOACCESS = 0x01;

        internal static bool IsExecutable(uint protect)
        {
            uint p = protect & 0xFF;   // without PAGE_GUARD / NOCACHE / WRITECOMBINE
            return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
        }

        internal static string ProtectText(uint protect)
        {
            switch (protect & 0xFF)
            {
                case PAGE_EXECUTE: return "execute";
                case PAGE_EXECUTE_READ: return "execute+read";
                case PAGE_EXECUTE_READWRITE: return "execute+read+WRITE";
                case PAGE_EXECUTE_WRITECOPY: return "execute+write-copy";
                default: return "0x" + protect.ToString("X");
            }
        }

        /// <summary>True for the start of a Windows program image: "MZ", then "PE\0\0" at the offset stored at 0x3C.</summary>
        internal static bool LooksLikePeHeader(byte[] buf, int length)
        {
            if (buf == null || length < 0x40 || buf[0] != (byte)'M' || buf[1] != (byte)'Z') return false;
            int lfanew = BitConverter.ToInt32(buf, 0x3C);
            if (lfanew < 0x40 || lfanew > length - 4) return false;
            return buf[lfanew] == (byte)'P' && buf[lfanew + 1] == (byte)'E' && buf[lfanew + 2] == 0 && buf[lfanew + 3] == 0;
        }

        /// <summary>A program image found in memory that no file on disk backs.</summary>
        public sealed class HiddenImage
        {
            public long Address;           // allocation base (where the PE header is)
            public long ExecutableBytes;   // executable bytes in that allocation
            public string Protection;      // most permissive executable protection seen
            /// <summary>Some of it is writable AND executable at once - classic injection, rare in legitimate code.</summary>
            public bool WritableAndExecutable;
        }

        /// <summary>Text of the error when a process's address space has more regions than one walk checks.</summary>
        public const string TooFragmented = "address space too fragmented to check completely";

        private const int MaxRegions = 200000;   // safety limit for one process's address space walk

        /// <summary>
        /// Walks a process's memory and returns allocations that are executable, NOT backed by an image file
        /// (private or mapped memory), and start with a PE header - the footprint of reflective DLL injection or
        /// manual mapping. JIT code (browsers' JavaScript engines, .NET) is executable private memory too, but it
        /// never carries a PE header, so it is not reported. Read-only. <paramref name="error"/> is set when the
        /// process cannot be opened or read (protected, or needs Administrator).
        /// </summary>
        public static List<HiddenImage> FindHiddenImages(int pid, out string error)
        {
            error = null;
            var result = new List<HiddenImage>();
            using (var h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid))
            {
                if (h.IsInvalid) { error = "cannot open the process (error " + Marshal.GetLastWin32Error() + ")"; return result; }

                // pass 1: executable non-image memory, grouped by allocation
                var exec = new Dictionary<long, HiddenImage>();
                var mbiSize = (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
                long addr = 0;
                bool finished = false;
                for (int i = 0; i < MaxRegions; i++)
                {
                    if (VirtualQueryEx(h, new IntPtr(addr), out var mbi, mbiSize) == UIntPtr.Zero) { finished = true; break; }   // end of the address space
                    long size = (long)mbi.RegionSize.ToUInt64();
                    if (size <= 0) { finished = true; break; }
                    if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
                        (mbi.Protect & PAGE_GUARD) == 0 && IsExecutable(mbi.Protect))
                    {
                        long ab = mbi.AllocationBase.ToInt64();
                        if (!exec.TryGetValue(ab, out var img))
                            exec[ab] = img = new HiddenImage { Address = ab, Protection = ProtectText(mbi.Protect) };
                        img.ExecutableBytes += size;
                        if ((mbi.Protect & 0xFF) == PAGE_EXECUTE_READWRITE)
                        {
                            img.Protection = ProtectText(mbi.Protect);
                            img.WritableAndExecutable = true;
                        }
                    }
                    long next = mbi.BaseAddress.ToInt64() + size;
                    if (next <= addr) { finished = true; break; }
                    addr = next;
                }
                // malware could pad the address space to push its image past the limit: say so instead of looking clean
                if (!finished) error = TooFragmented;

                // pass 2: does the allocation start with a PE header?
                var buf = new byte[0x1000];
                foreach (var img in exec.Values)
                {
                    if (!ReadProcessMemory(h, new IntPtr(img.Address), buf, (UIntPtr)buf.Length, out var read)) continue;   // header page unreadable
                    if (LooksLikePeHeader(buf, (int)read.ToUInt64())) result.Add(img);
                }
            }
            return result;
        }

        // =====================================================================
        // TCP connections (IPv4 + IPv6, with owning PID)
        // =====================================================================
        [DllImport("iphlpapi.dll")]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize,
            [MarshalAs(UnmanagedType.Bool)] bool bOrder, int ulAf, int tableClass, uint reserved);

        public sealed class TcpRow
        {
            public string State, LocalAddress, RemoteAddress;
            public int LocalPort, RemotePort, Pid;
            /// <summary>IPv4 only: the raw row, for the per-connection statistics (null for IPv6).</summary>
            internal MIB_TCPROW? Raw4;
        }

        // ---------------------------------------------------------------- per-connection byte counters (TCP ESTATS)
        // MIB_TCPROW (tcpmib.h): 5 x DWORD = 20 bytes. Addresses and ports in network byte order, as GetExtendedTcpTable returns them.
        [StructLayout(LayoutKind.Sequential)]
        internal struct MIB_TCPROW
        {
            public uint dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort;
        }

        // TCP_ESTATS_DATA_RW_v0 (tcpestats.h): BOOLEAN EnableCollection = 1 byte.
        [StructLayout(LayoutKind.Sequential)]
        private struct TCP_ESTATS_DATA_RW_v0
        {
            public byte EnableCollection;
        }

        // TCP_ESTATS_DATA_ROD_v0 (tcpestats.h). Sequential layout reproduces the C alignment: 96 bytes.
        [StructLayout(LayoutKind.Sequential)]
        private struct TCP_ESTATS_DATA_ROD_v0
        {
            public ulong DataBytesOut, DataSegsOut, DataBytesIn, DataSegsIn, SegsOut, SegsIn;
            public uint SoftErrors, SoftErrorReason, SndUna, SndNxt, SndMax;
            public ulong ThruBytesAcked;
            public uint RcvNxt;
            public ulong ThruBytesReceived;
        }

        private const int TcpConnectionEstatsData = 1;   // TCP_ESTATS_TYPE

        // ULONG SetPerTcpConnectionEStats(PMIB_TCPROW Row, TCP_ESTATS_TYPE EstatsType, PUCHAR Rw, ULONG RwVersion, ULONG RwSize, ULONG Offset)
        [DllImport("iphlpapi.dll")]
        private static extern uint SetPerTcpConnectionEStats(ref MIB_TCPROW row, int estatsType,
            ref TCP_ESTATS_DATA_RW_v0 rw, uint rwVersion, uint rwSize, uint offset);

        // ULONG GetPerTcpConnectionEStats(PMIB_TCPROW Row, TCP_ESTATS_TYPE EstatsType, PUCHAR Rw, ULONG RwVersion, ULONG RwSize,
        //                                 PUCHAR Ros, ULONG RosVersion, ULONG RosSize, PUCHAR Rod, ULONG RodVersion, ULONG RodSize)
        [DllImport("iphlpapi.dll")]
        private static extern uint GetPerTcpConnectionEStats(ref MIB_TCPROW row, int estatsType,
            IntPtr rw, uint rwVersion, uint rwSize, IntPtr ros, uint rosVersion, uint rosSize,
            out TCP_ESTATS_DATA_ROD_v0 rod, uint rodVersion, uint rodSize);

        // GetPerTcpConnectionEStats overload that reads the Rw part (is collection on?)
        [DllImport("iphlpapi.dll", EntryPoint = "GetPerTcpConnectionEStats")]
        private static extern uint GetPerTcpConnectionEStatsRw(ref MIB_TCPROW row, int estatsType,
            out TCP_ESTATS_DATA_RW_v0 rw, uint rwVersion, uint rwSize, IntPtr ros, uint rosVersion, uint rosSize,
            IntPtr rod, uint rodVersion, uint rodSize);

        /// <summary>
        /// Turns Windows' in-memory byte counters on or off for one IPv4 connection. Needs Administrator (returns false
        /// otherwise). This is a small change to system state: the counters live only in memory and disappear when the
        /// connection closes; the connection itself is not altered. The upload monitor turns off again what it turned on.
        /// </summary>
        internal static bool SetByteCounting(MIB_TCPROW row, bool on)
        {
            var rw = new TCP_ESTATS_DATA_RW_v0 { EnableCollection = (byte)(on ? 1 : 0) };
            return SetPerTcpConnectionEStats(ref row, TcpConnectionEstatsData, ref rw, 0, (uint)Marshal.SizeOf<TCP_ESTATS_DATA_RW_v0>(), 0) == 0;
        }

        /// <summary>Whether byte counting is already on for this connection (e.g. turned on by Resource Monitor); null if unknown.</summary>
        internal static bool? IsByteCountingOn(MIB_TCPROW row)
        {
            uint r = GetPerTcpConnectionEStatsRw(ref row, TcpConnectionEstatsData, out var rw, 0, (uint)Marshal.SizeOf<TCP_ESTATS_DATA_RW_v0>(),
                IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0);
            return r == 0 ? rw.EnableCollection != 0 : (bool?)null;
        }

        /// <summary>Bytes sent and received on one IPv4 connection since counting was turned on; null if not available.</summary>
        internal static Tuple<ulong, ulong> ReadByteCounts(MIB_TCPROW row)
        {
            uint r = GetPerTcpConnectionEStats(ref row, TcpConnectionEstatsData, IntPtr.Zero, 0, 0, IntPtr.Zero, 0, 0,
                out var rod, 0, (uint)Marshal.SizeOf<TCP_ESTATS_DATA_ROD_v0>());
            return r == 0 ? Tuple.Create(rod.DataBytesOut, rod.DataBytesIn) : null;
        }

        internal static int EstatsRodSize => Marshal.SizeOf<TCP_ESTATS_DATA_ROD_v0>();

        private static string TcpState(int s)
        {
            switch (s)
            {
                case 1: return "Closed"; case 2: return "Listen"; case 3: return "SynSent"; case 4: return "SynReceived";
                case 5: return "Established"; case 6: return "FinWait1"; case 7: return "FinWait2"; case 8: return "CloseWait";
                case 9: return "Closing"; case 10: return "LastAck"; case 11: return "TimeWait"; case 12: return "DeleteTcb";
                default: return "Unknown";
            }
        }

        private static int NetPort(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

        public static List<TcpRow> GetTcpConnections()
        {
            var rows = new List<TcpRow>();
            ReadTable(2 /*AF_INET*/, rows);
            ReadTable(23 /*AF_INET6*/, rows);
            return rows;
        }

        private static void ReadTable(int af, List<TcpRow> rows)
        {
            const int TCP_TABLE_OWNER_PID_ALL = 5;
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
            for (int attempt = 0; attempt < 4 && size > 0; attempt++)
            {
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint r = GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                    if (r == 122 /*ERROR_INSUFFICIENT_BUFFER*/) continue;
                    if (r != 0) return;
                    int n = Marshal.ReadInt32(buf);
                    if (af == 2)
                    {
                        // MIB_TCPROW_OWNER_PID: 6 x DWORD
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr p = buf + 4 + i * 24;
                            rows.Add(new TcpRow
                            {
                                State = TcpState(Marshal.ReadInt32(p, 0)),
                                LocalAddress = new IPAddress((uint)Marshal.ReadInt32(p, 4)).ToString(),
                                LocalPort = NetPort(Marshal.ReadInt32(p, 8)),
                                RemoteAddress = new IPAddress((uint)Marshal.ReadInt32(p, 12)).ToString(),
                                RemotePort = NetPort(Marshal.ReadInt32(p, 16)),
                                Pid = Marshal.ReadInt32(p, 20),
                                // the row exactly as Windows reported it, for the per-connection statistics calls
                                Raw4 = new MIB_TCPROW
                                {
                                    dwState = (uint)Marshal.ReadInt32(p, 0), dwLocalAddr = (uint)Marshal.ReadInt32(p, 4),
                                    dwLocalPort = (uint)Marshal.ReadInt32(p, 8), dwRemoteAddr = (uint)Marshal.ReadInt32(p, 12),
                                    dwRemotePort = (uint)Marshal.ReadInt32(p, 16)
                                }
                            });
                        }
                    }
                    else
                    {
                        // MIB_TCP6ROW_OWNER_PID: local[16], scope, port, remote[16], scope, port, state, pid = 56 bytes
                        var a = new byte[16];
                        for (int i = 0; i < n; i++)
                        {
                            IntPtr p = buf + 4 + i * 56;
                            Marshal.Copy(p, a, 0, 16);
                            string la = V6(a, Marshal.ReadInt32(p, 16));
                            int lp = NetPort(Marshal.ReadInt32(p, 20));
                            Marshal.Copy(p + 24, a, 0, 16);
                            string ra = V6(a, Marshal.ReadInt32(p, 40));
                            rows.Add(new TcpRow
                            {
                                LocalAddress = la, LocalPort = lp, RemoteAddress = ra,
                                RemotePort = NetPort(Marshal.ReadInt32(p, 44)),
                                State = TcpState(Marshal.ReadInt32(p, 48)),
                                Pid = Marshal.ReadInt32(p, 52)
                            });
                        }
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        private static string V6(byte[] a, int scope)
        {
            var ip = new IPAddress(a, (uint)scope);
            if (ip.IsIPv4MappedToIPv6) return "::ffff:" + ip.MapToIPv4();
            return ip.ToString();
        }

        // =====================================================================
        // Authenticode (embedded signature, then Windows catalog) - no network access
        // =====================================================================
        public sealed class SigResult
        {
            public string Status;   // Valid, NotSigned, HashMismatch, Revoked, NotTrusted, Unreadable
            public string Signer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pUnion;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
        }

        [DllImport("wintrust.dll")]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll")]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll")]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner,
            [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner, uint idxCounterSigner);

        [DllImport("wintrust.dll")]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem,
            string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile,
            ref uint pcbHash, [Out] byte[] pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash,
            uint dwFlags, ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
        private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
        private const int CERT_E_REVOKED = unchecked((int)0x800B010C);
        private const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);

        public static SigResult VerifySignature(string path)
        {
            if (!File.Exists(path)) return new SigResult { Status = "Unreadable" };
            try
            {
                int r = VerifyFile(path, out string signer);
                if (r == 0) return new SigResult { Status = "Valid", Signer = signer };
                if (r == TRUST_E_BAD_DIGEST) return new SigResult { Status = "HashMismatch", Signer = signer };
                if (r == CERT_E_REVOKED || r == TRUST_E_EXPLICIT_DISTRUST) return new SigResult { Status = "Revoked", Signer = signer };
                if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN)
                {
                    int c = VerifyCatalog(path, out string catSigner);
                    if (c == 0) return new SigResult { Status = "Valid", Signer = catSigner };
                    return new SigResult { Status = "NotSigned" };
                }
                // WinVerifyTrust runs without revocation checks (it must never go online), so a revoked certificate
                // shows up here only as "not trusted". Look at the local revocation cache and Windows' list of
                // distrusted certificates instead - the same offline check the PowerShell engine does.
                if (SignerRevokedOffline(path)) return new SigResult { Status = "Revoked", Signer = signer };
                return new SigResult { Status = "NotTrusted", Signer = signer };
            }
            catch (Exception)
            {
                return new SigResult { Status = "Unreadable" };
            }
        }

        /// <summary>
        /// True if the certificate that signed <paramref name="path"/> (embedded Authenticode signature) is marked
        /// revoked in the local revocation cache, or explicitly distrusted by Windows. Never goes online
        /// (<see cref="X509RevocationMode.Offline"/>). False when there is no embedded signature or anything fails.
        /// </summary>
        internal static bool SignerRevokedOffline(string path)
        {
            try
            {
                using (var raw = X509Certificate.CreateFromSignedFile(path))
                using (var cert = new X509Certificate2(raw))
                using (var chain = new X509Chain())
                {
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
                    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
                    chain.Build(cert);
                    foreach (var st in chain.ChainStatus)
                        if ((st.Status & (X509ChainStatusFlags.Revoked | X509ChainStatusFlags.ExplicitDistrust)) != 0) return true;
                    return false;
                }
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static WINTRUST_DATA NewTrustData(uint unionChoice, IntPtr union) => new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = 2,                 // WTD_UI_NONE
            fdwRevocationChecks = 0,        // WTD_REVOKE_NONE
            dwUnionChoice = unionChoice,
            pUnion = union,
            dwStateAction = 1,              // WTD_STATEACTION_VERIFY
            dwProvFlags = 0x10 | 0x1000     // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL (never go online)
        };

        private static int RunTrust(ref WINTRUST_DATA data, out string signer)
        {
            signer = null;
            int r = WinVerifyTrust(new IntPtr(-1) /*INVALID_HANDLE_VALUE: no UI*/, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
            try
            {
                if (data.hWVTStateData != IntPtr.Zero) signer = ReadSigner(data.hWVTStateData);
            }
            finally
            {
                data.dwStateAction = 2;     // WTD_STATEACTION_CLOSE
                WinVerifyTrust(new IntPtr(-1), WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
            }
            return r;
        }

        private static string ReadSigner(IntPtr state)
        {
            IntPtr prov = WTHelperProvDataFromStateData(state);
            if (prov == IntPtr.Zero) return null;
            IntPtr sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
            if (sgnr == IntPtr.Zero) return null;
            IntPtr provCert = WTHelperGetProvCertFromChain(sgnr, 0);
            if (provCert == IntPtr.Zero) return null;
            // CRYPT_PROVIDER_CERT { DWORD cbStruct; PCCERT_CONTEXT pCert; ... } - pCert is pointer-aligned
            IntPtr ctx = Marshal.ReadIntPtr(provCert, IntPtr.Size);
            if (ctx == IntPtr.Zero) return null;
            using (var cert = new X509Certificate2(ctx))   // duplicates the context
            {
                string n = cert.GetNameInfo(X509NameType.SimpleName, false);
                return string.IsNullOrEmpty(n) ? cert.Subject : n;
            }
        }

        private static int VerifyFile(string path, out string signer)
        {
            IntPtr pPath = Marshal.StringToHGlobalUni(path);
            IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(new WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath
                }, pInfo, false);
                var data = NewTrustData(1 /*WTD_CHOICE_FILE*/, pInfo);
                return RunTrust(ref data, out signer);
            }
            finally { Marshal.FreeHGlobal(pInfo); Marshal.FreeHGlobal(pPath); }
        }

        private static int VerifyCatalog(string path, out string signer)
        {
            signer = null;
            int last = TRUST_E_NOSIGNATURE;
            foreach (var alg in new[] { "SHA256", null /*SHA1*/ })
            {
                if (!CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
                try
                {
                    byte[] hash;
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        uint cb = 0;
                        CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref cb, null, 0);
                        if (cb == 0 || cb > 256) continue;
                        hash = new byte[cb];
                        if (!CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref cb, hash, 0)) continue;
                    }
                    IntPtr prev = IntPtr.Zero;
                    IntPtr catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, (uint)hash.Length, 0, ref prev);
                    if (catInfo == IntPtr.Zero) continue;
                    try
                    {
                        var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                        if (!CryptCATCatalogInfoFromContext(catInfo, ref ci, 0)) continue;
                        var tag = new StringBuilder(hash.Length * 2);
                        foreach (var b in hash) tag.Append(b.ToString("X2"));

                        IntPtr pCat = Marshal.StringToHGlobalUni(ci.wszCatalogFile);
                        IntPtr pTag = Marshal.StringToHGlobalUni(tag.ToString());
                        IntPtr pMember = Marshal.StringToHGlobalUni(path);
                        IntPtr pHash = Marshal.AllocHGlobal(hash.Length);
                        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                        try
                        {
                            Marshal.Copy(hash, 0, pHash, hash.Length);
                            Marshal.StructureToPtr(new WINTRUST_CATALOG_INFO
                            {
                                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                                pcwszCatalogFilePath = pCat,
                                pcwszMemberTag = pTag,
                                pcwszMemberFilePath = pMember,
                                pbCalculatedFileHash = pHash,
                                cbCalculatedFileHash = (uint)hash.Length,
                                hCatAdmin = admin
                            }, pInfo, false);
                            var data = NewTrustData(2 /*WTD_CHOICE_CATALOG*/, pInfo);
                            last = RunTrust(ref data, out signer);
                            if (last == 0) return 0;
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(pInfo); Marshal.FreeHGlobal(pHash);
                            Marshal.FreeHGlobal(pMember); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pCat);
                        }
                    }
                    finally { CryptCATAdminReleaseCatalogContext(admin, catInfo, 0); }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                finally { CryptCATAdminReleaseContext(admin, 0); }
            }
            return last;
        }

        // =====================================================================
        // Program file scan: CreateDesktop / SetThreadDesktop in imports or as text
        // =====================================================================
        private static readonly string[] WatchedImports =
            { "CreateDesktopA", "CreateDesktopW", "CreateDesktopExA", "CreateDesktopExW", "SetThreadDesktop" };
        private static readonly string[] WatchedStrings = { "CreateDesktop", "SetThreadDesktop" };

        public sealed class PeResult
        {
            public string[] Imports = new string[0];
            public string[] Strings = new string[0];
            public string Error;
        }

        public static PeResult ScanFile(string path)
        {
            var r = new PeResult();
            var imps = new List<string>();
            var strs = new List<string>();
            try
            {
                var fi = new FileInfo(path);
                if (fi.Length > 300L * 1024 * 1024) { r.Error = "file too large to scan"; return r; }
                byte[] b;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    b = new byte[fs.Length];
                    int off = 0;
                    while (off < b.Length) { int n = fs.Read(b, off, b.Length - off); if (n <= 0) break; off += n; }
                }
                foreach (var s in WatchedStrings)
                {
                    if (IndexOf(b, Encoding.ASCII.GetBytes(s)) >= 0 || IndexOf(b, Encoding.Unicode.GetBytes(s)) >= 0)
                        strs.Add(s);
                }
                if (strs.Count > 0)
                {
                    try { ParseImports(b, imps); } catch (Exception e) { r.Error = "PE parse: " + e.Message; }
                }
            }
            catch (Exception e) { r.Error = e.Message; }
            r.Imports = imps.ToArray();
            r.Strings = strs.ToArray();
            return r;
        }

        private static int IndexOf(byte[] h, byte[] n)
        {
            int last = h.Length - n.Length;
            byte f = n[0];
            int i = 0;
            while (i <= last)
            {
                i = Array.IndexOf(h, f, i, last - i + 1);
                if (i < 0) return -1;
                int j = 1;
                while (j < n.Length && h[i + j] == n[j]) j++;
                if (j == n.Length) return i;
                i++;
            }
            return -1;
        }

        private static string ReadAscii(byte[] b, int off)
        {
            if (off < 0 || off >= b.Length) return null;
            int e = off;
            while (e < b.Length && b[e] != 0 && e - off < 512) e++;
            return Encoding.ASCII.GetString(b, off, e - off);
        }

        private static int RvaToOff(byte[] b, int secOff, int nSec, uint rva)
        {
            for (int i = 0; i < nSec; i++)
            {
                int s = secOff + i * 40;
                if (s + 40 > b.Length) break;
                uint vsize = BitConverter.ToUInt32(b, s + 8);
                uint va = BitConverter.ToUInt32(b, s + 12);
                uint rawSize = BitConverter.ToUInt32(b, s + 16);
                uint raw = BitConverter.ToUInt32(b, s + 20);
                uint size = Math.Max(vsize, rawSize);
                if (rva >= va && rva < va + size)
                {
                    long off = (long)rva - va + raw;
                    return off < b.Length ? (int)off : -1;
                }
            }
            return -1;
        }

        private static void ParseImports(byte[] b, List<string> found)
        {
            if (b.Length < 0x40 || b[0] != (byte)'M' || b[1] != (byte)'Z') return;
            int pe = BitConverter.ToInt32(b, 0x3C);
            if (pe <= 0 || pe + 24 > b.Length || BitConverter.ToUInt32(b, pe) != 0x4550) return;
            int nSec = BitConverter.ToUInt16(b, pe + 6);
            int optSize = BitConverter.ToUInt16(b, pe + 20);
            int opt = pe + 24;
            bool is64 = BitConverter.ToUInt16(b, opt) == 0x20b;
            int numDirs = BitConverter.ToInt32(b, opt + (is64 ? 108 : 92));
            int dd = opt + (is64 ? 112 : 96);
            int secOff = opt + optSize;
            if (numDirs > 1) ParseDir(b, secOff, nSec, BitConverter.ToUInt32(b, dd + 8), is64, false, found);
            if (numDirs > 13) ParseDir(b, secOff, nSec, BitConverter.ToUInt32(b, dd + 13 * 8), is64, true, found);
        }

        private static void ParseDir(byte[] b, int secOff, int nSec, uint dirRva, bool is64, bool delay, List<string> found)
        {
            if (dirRva == 0) return;
            int d = RvaToOff(b, secOff, nSec, dirRva);
            if (d < 0) return;
            int step = delay ? 32 : 20;
            for (int guard = 0; guard < 4096 && d + step <= b.Length; guard++, d += step)
            {
                uint nameRva = BitConverter.ToUInt32(b, d + (delay ? 4 : 12));
                if (nameRva == 0) break;
                uint thunkRva;
                if (delay) thunkRva = BitConverter.ToUInt32(b, d + 16);
                else
                {
                    thunkRva = BitConverter.ToUInt32(b, d);
                    if (thunkRva == 0) thunkRva = BitConverter.ToUInt32(b, d + 16);
                }
                int t = RvaToOff(b, secOff, nSec, thunkRva);
                if (t < 0) continue;
                int tsz = is64 ? 8 : 4;
                for (int g2 = 0; g2 < 100000 && t + tsz <= b.Length; g2++, t += tsz)
                {
                    ulong v = is64 ? BitConverter.ToUInt64(b, t) : BitConverter.ToUInt32(b, t);
                    if (v == 0) break;
                    bool ordinal = is64 ? (v & 0x8000000000000000UL) != 0 : (v & 0x80000000UL) != 0;
                    if (ordinal) continue;
                    int n = RvaToOff(b, secOff, nSec, (uint)(v & 0x7FFFFFFF));
                    if (n < 0) continue;
                    string fn = ReadAscii(b, n + 2);
                    if (fn != null && Array.IndexOf(WatchedImports, fn) >= 0 && !found.Contains(fn)) found.Add(fn);
                }
            }
        }
    }
}
