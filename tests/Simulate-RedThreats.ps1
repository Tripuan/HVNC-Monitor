#requires -Version 5.1
<#
.SYNOPSIS
    Harmless simulator that makes the HVNC Monitor show RED, so you can check that it works.

.DESCRIPTION
    Nothing here is malware. It imitates the *signs* the monitor looks for and cleans up afterwards:

      HiddenDesktop  An unsigned test program creates a hidden desktop "HvncSimDesktop" and puts an
                     invisible window on it (CreateDesktop + SetThreadDesktop, like HVNC).
      Masquerade     The same test program runs from %TEMP% under the name svchost.exe.
      Mstsc          The test program runs from %TEMP% under the name mstsc.exe (Remote Desktop client
                     outside System32).
      RatPorts       The test program listens on 127.0.0.1 ports 56001 (PureRAT / PureHVNC) and
                     4782 (Quasar RAT) and 4444 (Metasploit / Meterpreter). Loopback only: nothing is reachable from the network.
      BrowserDebug   Microsoft Edge is started by PowerShell with a separate, empty profile in %TEMP% and
                     remote debugging on 127.0.0.1:9229. An Edge window opens; it is closed at the end.
      StartupEntry   A temporary value "HvncSimStartup" in your Run key (HKCU, this user only) points to the
                     test program. It is removed at the end; if the PC restarts first, the test program would
                     only start and exit after one second.

    The test program is compiled on the spot (not signed) into %TEMP%\HvncSim. Everything is stopped and
    deleted when the time is up or when you press Ctrl+C.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Simulate-RedThreats.ps1
    Runs every scenario for 60 seconds.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Simulate-RedThreats.ps1 -Scenario HiddenDesktop,RatPorts -Seconds 120
#>
[CmdletBinding()]
param(
    [string[]]$Scenario = 'All',
    [ValidateRange(10, 3600)][int]$Seconds = 60,
    # For automated tests (tests\Test-Detections.ps1): write what the monitor must show as JSON to this file
    # once every scenario has started, and stop early (with the normal clean-up) as soon as -StopFile exists.
    [string]$ExpectFile,
    [string]$StopFile
)

$ErrorActionPreference = 'Stop'
$valid = 'All', 'HiddenDesktop', 'Masquerade', 'Mstsc', 'RatPorts', 'BrowserDebug', 'ShortLivedLauncher', 'InjectedCode', 'StartupEntry'
# accept "-Scenario A,B" both from PowerShell (array) and from cmd / -File (one comma-separated string)
$Scenario = @($Scenario | ForEach-Object { $_ -split '[,; ]+' } | Where-Object { $_ })
foreach ($s in $Scenario) {
    if ($valid -notcontains $s) { throw "Unknown scenario '$s'. Use: $($valid -join ', ')" }
}
if ($Scenario -contains 'All') { $Scenario = 'HiddenDesktop', 'Masquerade', 'Mstsc', 'RatPorts', 'BrowserDebug', 'ShortLivedLauncher', 'InjectedCode', 'StartupEntry' }
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'HvncSimStartup'

$root = Join-Path $env:TEMP 'HvncSim'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$simExe = Join-Path $root 'hvnc-sim.exe'

# ---------------------------------------------------------------------------
# Test program: optional hidden desktop with one window, optional loopback listeners, then sleeps.
# ---------------------------------------------------------------------------
$source = @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

public static class HvncSim
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr devmode, uint flags, uint access, IntPtr sa);
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetThreadDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CloseDesktop(IntPtr hDesktop);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateWindowExW(uint ex, string cls, string name, uint style, int x, int y, int w, int h,
                                         IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool DestroyWindow(IntPtr hWnd);

    public static int Main(string[] args)
    {
        int seconds = 60;
        string desktop = null;
        var ports = new List<int>();
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--seconds") seconds = int.Parse(args[i + 1]);
            if (args[i] == "--desktop") desktop = args[i + 1];
            if (args[i] == "--listen") foreach (var p in args[i + 1].Split(',')) ports.Add(int.Parse(p));
        }

        var listeners = new List<TcpListener>();
        foreach (var p in ports)
        {
            try { var l = new TcpListener(IPAddress.Loopback, p); l.Start(); listeners.Add(l); } catch { }
        }

        if (Array.IndexOf(args, "--stream") >= 0)
        {
            // imitates a screen being streamed: about 320 KB/s, steadily, over a LOOPBACK connection to this same
            // test program (nothing leaves the PC; the data is zeros)
            var server = new TcpListener(IPAddress.Loopback, 0);
            server.Start();
            int port = ((IPEndPoint)server.LocalEndpoint).Port;
            new Thread(() =>
            {
                try
                {
                    using (var inbound = server.AcceptTcpClient())
                    using (var s = inbound.GetStream())
                    {
                        var sink = new byte[65536];
                        while (s.Read(sink, 0, sink.Length) > 0) { }
                    }
                }
                catch { }
            }) { IsBackground = true }.Start();
            new Thread(() =>
            {
                try
                {
                    using (var client = new TcpClient())
                    {
                        client.Connect(IPAddress.Loopback, port);
                        var frame = new byte[32768];
                        using (var s = client.GetStream())
                            while (true) { s.Write(frame, 0, frame.Length); Thread.Sleep(100); }
                    }
                }
                catch { }
            }) { IsBackground = true }.Start();
        }

        IntPtr desk = IntPtr.Zero;
        Thread t = null;
        if (desktop != null)
        {
            desk = CreateDesktopW(desktop, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000 /*GENERIC_ALL*/, IntPtr.Zero);
            if (desk != IntPtr.Zero)
            {
                t = new Thread(() =>
                {
                    SetThreadDesktop(desk);
                    IntPtr w = CreateWindowExW(0, "STATIC", "hvnc-sim", 0x10000000 /*WS_VISIBLE*/, 0, 0, 300, 200,
                                               IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    Thread.Sleep(seconds * 1000);
                    if (w != IntPtr.Zero) DestroyWindow(w);
                });
                t.IsBackground = true;
                t.Start();
            }
        }

        Thread.Sleep(seconds * 1000);
        if (t != null) t.Join(2000);
        if (desk != IntPtr.Zero) CloseDesktop(desk);
        foreach (var l in listeners) l.Stop();
        return 0;
    }
}
'@

# Plain version without any desktop functions, so each scenario shows only its own warning.
$plainSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;

public static class PlainSim
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr lpAddress, UIntPtr dwSize, uint flAllocationType, uint flProtect);

    public static int Main(string[] args)
    {
        int seconds = 60, liveMs = 0;
        string launch = null, launchArgs = "";
        if (Array.IndexOf(args, "--fake-injection") >= 0)
        {
            // Imitates reflective DLL injection INSIDE THIS TEST PROCESS ONLY: executable memory that no file backs,
            // holding a copy of this program's own PE header. Nothing in it is ever executed.
            IntPtr mem = VirtualAlloc(IntPtr.Zero, (UIntPtr)0x10000, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, 0x40 /*PAGE_EXECUTE_READWRITE*/);
            if (mem != IntPtr.Zero)
            {
                var header = new byte[0x1000];
                Marshal.Copy(Process.GetCurrentProcess().MainModule.BaseAddress, header, 0, header.Length);
                Marshal.Copy(header, 0, mem, header.Length);
            }
        }
        var listeners = new List<TcpListener>();
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--seconds") seconds = int.Parse(args[i + 1]);
            if (args[i] == "--live-ms") liveMs = int.Parse(args[i + 1]);       // exit after this many milliseconds
            if (args[i] == "--launch") launch = args[i + 1];                     // start this program first (like a loader)
            if (args[i] == "--launch-args") launchArgs = args[i + 1];
            if (args[i] == "--listen")
                foreach (var p in args[i + 1].Split(','))
                {
                    try { var l = new TcpListener(IPAddress.Loopback, int.Parse(p)); l.Start(); listeners.Add(l); } catch { }
                }
        }
        if (launch != null)
        {
            try { Process.Start(new ProcessStartInfo(launch, launchArgs) { UseShellExecute = false }); } catch { }
        }
        Thread.Sleep(liveMs > 0 ? liveMs : seconds * 1000);
        foreach (var l in listeners) l.Stop();
        return 0;
    }
}
'@
$plainExe = Join-Path $root 'plain-sim.exe'

if (-not (Test-Path -LiteralPath $simExe)) {
    Write-Host "Compiling the unsigned test programs into $root"
    Add-Type -TypeDefinition $source -OutputAssembly $simExe -OutputType WindowsApplication
}
if (-not (Test-Path -LiteralPath $plainExe)) {
    Add-Type -TypeDefinition $plainSource -OutputAssembly $plainExe -OutputType WindowsApplication
}

$started = New-Object System.Collections.ArrayList
$edgeProfile = Join-Path $root 'EdgeProfile'
$edgeProfile2 = Join-Path $root 'EdgeProfile2'
$edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

function Start-Sim([string]$ExeName, [string]$SimArgs) {
    $exe = $simExe
    if ($ExeName -ne 'hvnc-sim.exe') {
        $exe = Join-Path $root $ExeName
        Copy-Item -LiteralPath $plainExe -Destination $exe -Force
    }
    $p = Start-Process -FilePath $exe -ArgumentList "--seconds $($Seconds + 30) $SimArgs" -PassThru
    [void]$started.Add($p)
    Write-Host ("  started {0} (PID {1}) {2}" -f $ExeName, $p.Id, $SimArgs)
}

$expect = New-Object System.Collections.ArrayList
# Machine-readable version of $expect: one entry per row the monitor must show as SUSPICIOUS (Red).
# category = Desktop / Process / Connection, program = name in the row, port = connection port (0 = any),
# reason = regex that must match one of the row's reasons. Reason texts are the same in both engines.
$expectRows = New-Object System.Collections.ArrayList
# engines: which monitor engines must detect it ('exe,ps' = both; 'exe' = checks that exist only in AntiHVNC.exe)
# -AdminOnly: the check needs the monitor to run as Administrator (skipped otherwise)
function Add-Expect([string]$Scen, [string]$Category, [string]$Program, [int]$Port, [string]$Reason, [string]$Engines = 'exe,ps', [switch]$AdminOnly) {
    [void]$expectRows.Add([ordered]@{ scenario = $Scen; category = $Category; program = $Program; port = $Port; reason = $Reason; engines = $Engines; adminOnly = [bool]$AdminOnly })
}
try {
    Write-Host ''
    Write-Host "Starting scenarios for $Seconds seconds: $($Scenario -join ', ')" -ForegroundColor Cyan

    if ($Scenario -contains 'HiddenDesktop') {
        Start-Sim 'hvnc-sim.exe' '--desktop HvncSimDesktop --stream'
        [void]$expect.Add('Desktops tab: HvncSimDesktop = SUSPICIOUS; hvnc-sim.exe = SUSPICIOUS (windows on the hidden desktop, unsigned + CreateDesktop)')
        Add-Expect 'HiddenDesktop' 'Desktop' 'HvncSimDesktop' 0 'NOT a normal Windows desktop'
        Add-Expect 'HiddenDesktop' 'Process' 'hvnc-sim.exe' 0 'windows on the HIDDEN desktop'
        Add-Expect 'HiddenDesktop' 'Process' 'hvnc-sim.exe' 0 'UNSIGNED program that can create hidden desktops'
        # it also streams ~320 KB/s over loopback; Windows' upload counters need Administrator
        Add-Expect 'ScreenStream' 'Process' 'hvnc-sim.exe' 0 'Steady upload of about' 'exe' -AdminOnly
    }
    if ($Scenario -contains 'Masquerade') {
        Start-Sim 'svchost.exe' ''
        [void]$expect.Add('Programs tab: svchost.exe from %TEMP%\HvncSim = SUSPICIOUS (Windows system file name in the wrong folder)')
        Add-Expect 'Masquerade' 'Process' 'svchost.exe' 0 'masquerading'
    }
    if ($Scenario -contains 'Mstsc') {
        Start-Sim 'mstsc.exe' ''
        [void]$expect.Add('Programs tab: mstsc.exe = SUSPICIOUS (Remote Desktop client outside System32)')
        Add-Expect 'Mstsc' 'Process' 'mstsc.exe' 0 'running outside System32'
    }
    if ($Scenario -contains 'RatPorts') {
        Start-Sim 'rat-ports.exe' '--listen 56001,4782,4444'
        [void]$expect.Add('Network tab: rat-ports.exe listening on 56001 (PureRAT / PureHVNC), 4782 (Quasar) and 4444 (Metasploit) = SUSPICIOUS')
        Add-Expect 'RatPorts' 'Connection' 'rat-ports.exe' 56001 'PureRAT / PureHVNC'
        Add-Expect 'RatPorts' 'Connection' 'rat-ports.exe' 4782 'Quasar RAT'
        Add-Expect 'RatPorts' 'Connection' 'rat-ports.exe' 4444 'Metasploit / Meterpreter'
    }
    if ($Scenario -contains 'BrowserDebug') {
        $edge = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($edge) {
            $edgeArgs = "--user-data-dir=`"$edgeProfile`" --remote-debugging-port=9229 --no-first-run --no-default-browser-check about:blank"
            Start-Process -FilePath $edge -ArgumentList $edgeArgs | Out-Null
            Write-Host "  started Microsoft Edge with remote debugging and a Temp profile (a window will open)"
            [void]$expect.Add('Programs tab: msedge.exe = SUSPICIOUS (remote debugging ON, started by powershell.exe, profile in Temp)')
            Add-Expect 'BrowserDebug' 'Process' 'msedge.exe' 0 'remote debugging ON'
        } else {
            Write-Host '  Microsoft Edge not found - BrowserDebug skipped' -ForegroundColor Yellow
        }
    }
    if ($Scenario -contains 'InjectedCode') {
        # a TEST program named msedge.exe (never the real browser) holds a program image in memory with no file behind it
        $fakeDir = Join-Path $root 'injected'
        New-Item -ItemType Directory -Force -Path $fakeDir | Out-Null
        $fake = Join-Path $fakeDir 'msedge.exe'
        Copy-Item -LiteralPath $plainExe -Destination $fake -Force
        $p = Start-Process -FilePath $fake -ArgumentList "--seconds $($Seconds + 30) --fake-injection" -PassThru
        [void]$started.Add($p)
        Write-Host "  started a test program named msedge.exe (PID $($p.Id)) with a fake injected program image in its own memory"
        [void]$expect.Add('Programs tab: msedge.exe from %TEMP%\HvncSim\injected = SUSPICIOUS (program code in memory that belongs to no file)')
        Add-Expect 'InjectedCode' 'Process' 'msedge.exe' 0 'memory that belongs to NO file' 'exe'
    }
    if ($Scenario -contains 'ShortLivedLauncher') {
        if ($edge) {
            # an unsigned "loader" in %TEMP% starts Edge and exits after 0.6 s - shorter than one scan interval
            $loader = Join-Path $root 'update-helper.exe'
            Copy-Item -LiteralPath $plainExe -Destination $loader -Force
            $edgeArgs2 = "--user-data-dir=$edgeProfile2 --no-first-run --no-default-browser-check about:blank"
            Start-Process -FilePath $loader -ArgumentList "--live-ms 600 --launch `"$edge`" --launch-args `"$edgeArgs2`"" | Out-Null
            Write-Host "  started update-helper.exe, which starts Microsoft Edge and exits after 0.6 s (another Edge window opens)"
            [void]$expect.Add('Programs tab: msedge.exe = SUSPICIOUS (started by an unsigned program that already exited) - needs the monitor running (or --watch-seconds)')
            Add-Expect 'ShortLivedLauncher' 'Process' 'msedge.exe' 0 'started by an UNSIGNED program \(it has already exited\).*like a malware loader' 'exe'
        } else {
            Write-Host '  Microsoft Edge not found - ShortLivedLauncher skipped' -ForegroundColor Yellow
        }
    }

    if ($Scenario -contains 'StartupEntry') {
        # this user's Run key only (no Administrator needed); the value is removed in the clean-up below
        # (a fresh profile, e.g. a CI runner, may not have the key yet - create it, never overwrite it)
        if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey | Out-Null }
        New-ItemProperty -Path $runKey -Name $runValue -Value "`"$simExe`" --seconds 1" -PropertyType String -Force | Out-Null
        Write-Host "  added Run value '$runValue' (this user) pointing to the test program"
        [void]$expect.Add("Startup tab: $runValue = SUSPICIOUS (unsigned program that starts automatically and can create hidden desktops)")
        Add-Expect 'StartupEntry' 'Startup' $runValue 0 'starts automatically and can create hidden desktops'
    }

    Write-Host ''
    Write-Host 'What the monitor should show within a few seconds:' -ForegroundColor Cyan
    foreach ($e in $expect) { Write-Host "  - $e" }
    Write-Host ''
    Write-Host "Everything is cleaned up automatically after $Seconds seconds (or press Ctrl+C)." -ForegroundColor DarkGray

    if ($ExpectFile) {
        $json = ConvertTo-Json -InputObject @($expectRows.ToArray()) -Depth 3
        [IO.File]::WriteAllText($ExpectFile, $json, (New-Object Text.UTF8Encoding($false)))
    }

    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { Write-Host ''; Write-Host 'Stop requested.'; break }
        Write-Host ("`r  {0,4} s left " -f [int]($end - (Get-Date)).TotalSeconds) -NoNewline
        Start-Sleep -Seconds 1
    }
    Write-Host ''
}
finally {
    Write-Host 'Cleaning up...' -ForegroundColor Cyan
    Remove-ItemProperty -Path $runKey -Name $runValue -ErrorAction SilentlyContinue
    foreach ($p in $started) { try { if (-not $p.HasExited) { $p.Kill() } } catch {} }
    # Edge processes that use the test profile (never touches your normal Edge windows)
    $marker = [regex]::Escape($root)   # both test profiles live under it
    Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match $marker } |
        ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop } catch {} }
    Start-Sleep -Seconds 2
    for ($i = 0; $i -lt 5 -and (Test-Path -LiteralPath $root); $i++) {
        try { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Seconds 1 }
    }
    if (Test-Path -LiteralPath $root) { Write-Host "Could not fully delete $root (a file is still in use) - safe to delete later." -ForegroundColor Yellow }
    else { Write-Host 'Done. The monitor should return to its normal colour within a few seconds.' -ForegroundColor Green }
}
