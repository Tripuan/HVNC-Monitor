# PostToolUse hook: runs PSScriptAnalyzer (errors only, same as CI) on a .ps1 file Claude just edited.
# Exit 2 sends the problems back to Claude; exit 0 otherwise. Skips quietly if the module is missing.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    $payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $path = $payload.tool_input.file_path
    if (-not $path -and $payload.tool_response) { $path = $payload.tool_response.filePath }
    if (-not $path -or $path -notmatch '\.ps1$' -or -not (Test-Path -LiteralPath $path)) { exit 0 }
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        [Console]::Error.WriteLine('PSScriptAnalyzer not installed: Install-Module PSScriptAnalyzer -Scope CurrentUser')
        exit 0
    }
    $issues = @(Invoke-ScriptAnalyzer -Path $path -Severity Error, ParseError)
    if ($issues.Count -eq 0) { exit 0 }
    $lines = $issues | ForEach-Object { "{0}:{1}  {2}  {3}" -f (Split-Path -Leaf $_.ScriptPath), $_.Line, $_.RuleName, $_.Message }
    [Console]::Error.WriteLine("PSScriptAnalyzer found $($issues.Count) error(s); CI will fail on these:`n" + ($lines -join "`n"))
    exit 2
} catch {
    [Console]::Error.WriteLine("lint-powershell hook failed: $_")
    exit 0
}
