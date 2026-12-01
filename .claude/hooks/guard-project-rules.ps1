# PreToolUse hook (Write|Edit): enforces two CONTRIBUTING.md rules before a file is changed.
#  1. No NuGet packages in the app: blocks a <PackageReference> in src/AntiHVNC/AntiHVNC.csproj
#     (the test project may still use packages).
#  2. Generated / local files are not hand-edited: AntiHVNC.exe, intel.json*, trusted.json, logs/, bin/, obj/.
# Exit 2 blocks the edit and tells Claude why.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    $payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $path = $payload.tool_input.file_path
    if (-not $path) { exit 0 }
    $p = $path -replace '\\', '/'

    if ($p -match '(^|/)src/AntiHVNC/AntiHVNC\.csproj$') {
        $new = "$($payload.tool_input.content)$($payload.tool_input.new_string)"
        if ($new -match '<PackageReference\b') {
            [Console]::Error.WriteLine('Blocked: the app must not take NuGet dependencies (CONTRIBUTING.md). AntiHVNC.exe has to run on plain .NET Framework 4.8 with nothing installed. Use a framework <Reference> or write the code yourself.')
            exit 2
        }
    }

    # build output anywhere; the monitor's local data files anywhere except under tests/ (fixtures may reuse the names)
    $buildOutput = '(^|/)(AntiHVNC\.exe$|(logs|bin|obj|TestResults)/)'
    $localData = '(^|/)(intel\.json(\.sha256|\.download)?|intel\.local\.json|trusted\.json|settings\.json)$'
    if ($p -match $buildOutput -or ($p -match $localData -and $p -notmatch '(^|/)tests/')) {
        [Console]::Error.WriteLine("Blocked: $path is generated or local data (build output, threat data, logs or the user's trust list), not source. Change the code that produces it instead.")
        exit 2
    }
    exit 0
} catch {
    [Console]::Error.WriteLine("guard-project-rules hook failed: $_")
    exit 0
}
