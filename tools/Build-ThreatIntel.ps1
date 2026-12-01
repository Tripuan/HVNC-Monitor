#requires -Version 5.1
<#
.SYNOPSIS
    Builds intel.json (known attacker servers and known-bad files) for HVNC Monitor from public feeds.

.DESCRIPTION
    Sources:
      - ThreatFox       (abuse.ch, CC0) C2 IOCs of the last N days: ip:port and domains.
      - Feodo Tracker   (abuse.ch, CC0) botnet C2 IP blocklist (no key needed).
      - MalwareBazaar   (abuse.ch, CC0) SHA256 of recent exe / dll samples of HVNC-capable families
                        (see -Families) and of samples tagged "hvnc".
      - LOLDrivers      (loldrivers.io, Apache-2.0) SHA256 of malicious and vulnerable Windows drivers.

    ThreatFox and MalwareBazaar need a free Auth-Key from https://auth.abuse.ch/ in the environment variable
    ABUSECH_AUTH_KEY. A source that fails is skipped; its "note" says why (the workflow shows a warning).

    Run it with Windows PowerShell 5.1: the LOLDrivers JSON has keys that differ only in case, which
    ConvertFrom-Json rejects, so it is read with .NET Framework's JavaScriptSerializer.

    Output format (format 1), read by src\AntiHVNC\ThreatIntel.cs:
      { "format": 1, "generated": "<UTC ISO>", "sources": [...],
        "servers": [ { "ip", "port", "family", "source", "confidence", "lastSeen", "ref" } ],
        "domains": [ { "domain", "family", "source", "confidence", "lastSeen", "ref" } ],
        "files":   [ { "sha256", "name", "family", "source", "kind", "confidence", "lastSeen", "ref" } ] }
      kind = malware | malicious-driver | vulnerable-driver

.EXAMPLE
    $env:ABUSECH_AUTH_KEY = '<key>'; .\tools\Build-ThreatIntel.ps1 -OutFile intel.json
#>
[CmdletBinding()]
param(
    [string]$OutFile = 'intel.json',
    [ValidateRange(1, 7)][int]$Days = 7,
    [ValidateRange(0, 100)][int]$MinConfidence = 50,
    # MalwareBazaar signature names of families that ship HVNC / hidden-desktop modules or are used with them
    # (names as MalwareBazaar spells them: e.g. "RemcosRAT", not "Remcos"; unknown names are listed in the source note)
    [string[]]$Families = @('PureHVNC', 'PureRAT', 'AsyncRAT', 'XWorm', 'RemcosRAT', 'VenomRAT', 'DCRat', 'NjRAT',
                            'QuasarRAT', 'AveMariaRAT', 'LOBSHOT', 'TinyNuke', 'TrickBot', 'DarkGate', 'IcedID'),
    [ValidateRange(1, 1000)][int]$SamplesPerFamily = 1000,
    # mainly for tests: read the feeds from local files instead of downloading them
    [string]$ThreatFoxFile,
    [string]$FeodoFile,
    [string]$MalwareBazaarFile,
    [string]$LolDriversFile,
    # with -Offline, sources without a local file are skipped instead of downloaded
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ua = @{ 'User-Agent' = 'HVNC-Monitor-intel-builder (+https://github.com/Tripuan/HVNC-Monitor)' }

function Test-PublicIp([string]$ip) {
    $a = $null
    if (-not [Net.IPAddress]::TryParse($ip, [ref]$a)) { return $false }
    if ([Net.IPAddress]::IsLoopback($a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($b[0] -eq 10 -or $b[0] -eq 0 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
    } elseif ($a.IsIPv6LinkLocal -or $a.IsIPv6SiteLocal -or ($b[0] -band 0xFE) -eq 0xFC) { return $false }
    return $true
}

function Get-Date10([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $s = $s.Trim()
    if ($s.Length -ge 10) { return $s.Substring(0, 10) }
    return $s
}

function Get-Key($dict, [string]$key) {
    if ($null -ne $dict -and $dict.ContainsKey($key)) { return $dict[$key] }
    return $null
}

function Read-LooseJson([string]$path) {
    # JavaScriptSerializer keeps keys that differ only in case ("init" / "INIT"), unlike ConvertFrom-Json
    if ($PSVersionTable.PSEdition -eq 'Core') { throw 'needs Windows PowerShell 5.1 (powershell.exe) to read this file' }
    Add-Type -AssemblyName System.Web.Extensions
    $js = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $js.MaxJsonLength = [int]::MaxValue
    $js.RecursionLimit = 1000
    return $js.DeserializeObject([IO.File]::ReadAllText($path, [Text.Encoding]::UTF8))
}

$servers = New-Object System.Collections.Generic.List[object]
$domains = New-Object System.Collections.Generic.List[object]
$files   = New-Object System.Collections.Generic.List[object]
$sources = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------- ThreatFox
$tfNote = $null; $tfCount = 0
try {
    if (-not $ThreatFoxFile -and $Offline) { throw 'offline' }
    if ($ThreatFoxFile) {
        $tf = Get-Content -LiteralPath $ThreatFoxFile -Raw | ConvertFrom-Json
    } else {
        if ([string]::IsNullOrWhiteSpace($env:ABUSECH_AUTH_KEY)) { throw 'ABUSECH_AUTH_KEY is not set' }
        $headers = $ua.Clone(); $headers['Auth-Key'] = $env:ABUSECH_AUTH_KEY
        $body = @{ query = 'get_iocs'; days = $Days } | ConvertTo-Json
        $tf = Invoke-RestMethod -Uri 'https://threatfox-api.abuse.ch/api/v1/' -Method Post -Headers $headers -Body $body -ContentType 'application/json' -TimeoutSec 120
    }
    if ($tf.query_status -ne 'ok') { throw "ThreatFox query_status: $($tf.query_status)" }
    foreach ($i in $tf.data) {
        $conf = [int]$i.confidence_level
        if ($conf -lt $MinConfidence) { continue }
        if ($i.threat_type -ne 'botnet_cc') { continue }          # only command-and-control servers
        $family = if ($i.malware_printable) { $i.malware_printable } else { $i.malware }
        $ref = "https://threatfox.abuse.ch/ioc/$($i.id)/"
        $last = Get-Date10 $(if ($i.last_seen) { $i.last_seen } else { $i.first_seen })
        switch ($i.ioc_type) {
            'ip:port' {
                $ip, $port = $i.ioc -split ':(?=\d+$)'
                $ip = $ip.Trim('[', ']')
                if (-not (Test-PublicIp $ip)) { continue }
                $servers.Add([ordered]@{ ip = $ip; port = [int]$port; family = $family; source = 'ThreatFox'; confidence = $conf; lastSeen = $last; ref = $ref })
                $tfCount++
            }
            'domain' {
                $d = $i.ioc.Trim().TrimEnd('.').ToLowerInvariant()
                if ($d -notmatch '^[a-z0-9.-]+\.[a-z0-9-]{2,}$') { continue }
                $domains.Add([ordered]@{ domain = $d; family = $family; source = 'ThreatFox'; confidence = $conf; lastSeen = $last; ref = $ref })
                $tfCount++
            }
        }
    }
} catch {
    $tfNote = "skipped: $($_.Exception.Message)"
    Write-Warning "ThreatFox $tfNote"
}
$sources.Add([ordered]@{ name = 'ThreatFox'; url = 'https://threatfox.abuse.ch'; license = 'CC0'; count = $tfCount; note = $tfNote })

# ---------------------------------------------------------------- Feodo Tracker
$fdNote = $null; $fdCount = 0
try {
    if (-not $FeodoFile -and $Offline) { throw 'offline' }
    if ($FeodoFile) {
        $fd = Get-Content -LiteralPath $FeodoFile -Raw | ConvertFrom-Json
    } else {
        $fd = Invoke-RestMethod -Uri 'https://feodotracker.abuse.ch/downloads/ipblocklist.json' -Headers $ua -TimeoutSec 120
    }
    foreach ($i in @($fd)) {
        if (-not (Test-PublicIp $i.ip_address)) { continue }
        # "online" now = high confidence; listed but offline = still known, lower confidence
        $conf = if ($i.status -eq 'online') { 100 } else { 75 }
        $servers.Add([ordered]@{
            ip = $i.ip_address; port = [int]$i.port; family = $i.malware; source = 'Feodo Tracker'; confidence = $conf
            lastSeen = Get-Date10 $i.last_online; ref = "https://feodotracker.abuse.ch/browse/host/$($i.ip_address)/"
        })
        $fdCount++
    }
} catch {
    $fdNote = "skipped: $($_.Exception.Message)"
    Write-Warning "Feodo Tracker $fdNote"
}
$sources.Add([ordered]@{ name = 'Feodo Tracker'; url = 'https://feodotracker.abuse.ch'; license = 'CC0'; count = $fdCount; note = $fdNote })

# ---------------------------------------------------------------- MalwareBazaar (known malware files)
$mbNote = $null; $mbCount = 0; $mbMissing = New-Object System.Collections.Generic.List[string]
try {
    if (-not $MalwareBazaarFile -and $Offline) { throw 'offline' }
    $responses = New-Object System.Collections.Generic.List[object]
    if ($MalwareBazaarFile) {
        $responses.Add((Get-Content -LiteralPath $MalwareBazaarFile -Raw | ConvertFrom-Json))
    } else {
        if ([string]::IsNullOrWhiteSpace($env:ABUSECH_AUTH_KEY)) { throw 'ABUSECH_AUTH_KEY is not set' }
        $headers = $ua.Clone(); $headers['Auth-Key'] = $env:ABUSECH_AUTH_KEY
        $queries = @($Families | ForEach-Object { @{ query = 'get_siginfo'; signature = $_; limit = $SamplesPerFamily } }) +
                   @(@{ query = 'get_taginfo'; tag = 'hvnc'; limit = $SamplesPerFamily })
        foreach ($q in $queries) {
            $r = Invoke-RestMethod -Uri 'https://mb-api.abuse.ch/api/v1/' -Method Post -Headers $headers -Body $q -TimeoutSec 120
            if ($r.query_status -eq 'ok') { $responses.Add($r) }
            elseif ($r.query_status -in 'signature_not_found', 'tag_not_found', 'no_results', 'illegal_signature') {
                $mbMissing.Add("$($q.signature)$($q.tag)")
            }
            else { throw "MalwareBazaar query_status: $($r.query_status)" }
        }
    }
    foreach ($r in $responses) {
        foreach ($i in $r.data) {
            if ($i.file_type -notin 'exe', 'dll') { continue }   # only things that can run as a program or DLL
            if ($i.sha256_hash -notmatch '^[0-9a-fA-F]{64}$') { continue }
            $files.Add([ordered]@{
                sha256 = $i.sha256_hash.ToUpperInvariant(); name = $i.file_name; family = $(if ($i.signature) { $i.signature } else { 'unknown' })
                source = 'MalwareBazaar'; kind = 'malware'; confidence = 100; lastSeen = Get-Date10 $i.first_seen
                ref = "https://bazaar.abuse.ch/sample/$($i.sha256_hash.ToLowerInvariant())/"
            })
            $mbCount++
        }
    }
    if ($mbMissing.Count) { $mbNote = "no samples for: $($mbMissing -join ', ')" }
} catch {
    $mbNote = "skipped: $($_.Exception.Message)"
    Write-Warning "MalwareBazaar $mbNote"
}
$sources.Add([ordered]@{ name = 'MalwareBazaar'; url = 'https://bazaar.abuse.ch'; license = 'CC0'; count = $mbCount; note = $mbNote })

# ---------------------------------------------------------------- LOLDrivers (malicious and vulnerable drivers)
$ldNote = $null; $ldCount = 0
try {
    if (-not $LolDriversFile -and $Offline) { throw 'offline' }
    $ldPath = $LolDriversFile
    if (-not $ldPath) {
        $ldPath = Join-Path ([IO.Path]::GetTempPath()) ("loldrivers-" + [Guid]::NewGuid().ToString('N') + '.json')
        Invoke-WebRequest -Uri 'https://www.loldrivers.io/api/drivers.json' -Headers $ua -UseBasicParsing -OutFile $ldPath -TimeoutSec 180
    }
    try { $drivers = Read-LooseJson $ldPath }
    finally { if (-not $LolDriversFile) { Remove-Item -LiteralPath $ldPath -ErrorAction SilentlyContinue } }

    foreach ($d in $drivers) {
        $cat = [string](Get-Key $d 'Category')
        $kind = if ($cat -match 'malicious') { 'malicious-driver' } else { 'vulnerable-driver' }
        $verified = [string](Get-Key $d 'Verified') -eq 'TRUE'
        $id = [string](Get-Key $d 'Id')
        $tags = @(Get-Key $d 'Tags')
        $created = Get-Date10 ([string](Get-Key $d 'Created'))
        foreach ($s in @(Get-Key $d 'KnownVulnerableSamples')) {
            $h = [string](Get-Key $s 'SHA256')
            if ($h -notmatch '^[0-9a-fA-F]{64}$') { continue }
            $name = @((Get-Key $s 'Filename'), (Get-Key $s 'OriginalFilename'), $tags[0]) | Where-Object { $_ } | Select-Object -First 1
            $files.Add([ordered]@{
                sha256 = $h.ToUpperInvariant(); name = [string]$name; family = $(if ($kind -eq 'malicious-driver') { 'Malicious driver' } else { 'Vulnerable driver' })
                source = 'LOLDrivers'; kind = $kind; confidence = $(if ($verified) { 100 } else { 60 }); lastSeen = $created
                ref = $(if ($id) { "https://www.loldrivers.io/drivers/$id/" } else { 'https://www.loldrivers.io/' })
            })
            $ldCount++
        }
    }
} catch {
    $ldNote = "skipped: $($_.Exception.Message)"
    Write-Warning "LOLDrivers $ldNote"
}
$sources.Add([ordered]@{ name = 'LOLDrivers'; url = 'https://www.loldrivers.io'; license = 'Apache-2.0'; count = $ldCount; note = $ldNote })

if ($servers.Count -eq 0 -and $domains.Count -eq 0 -and $files.Count -eq 0) { throw 'No data from any source - not writing an empty file.' }

# ---------------------------------------------------------------- de-duplicate and write
$srv = $servers | Group-Object { "$($_.ip)|$($_.port)" } | ForEach-Object { $_.Group | Sort-Object { $_.confidence } -Descending | Select-Object -First 1 } |
    Sort-Object { $_.ip }, { $_.port }
$dom = $domains | Group-Object { $_.domain } | ForEach-Object { $_.Group | Sort-Object { $_.confidence } -Descending | Select-Object -First 1 } |
    Sort-Object { $_.domain }
# one entry per SHA256: malicious beats vulnerable, then highest confidence (same rule as ThreatIntel.cs)
#   (on a tie the first one wins, so MalwareBazaar, which names the family, stays ahead of LOLDrivers)
function Get-FileScore($f) { $(if ($f.kind -eq 'vulnerable-driver') { 0 } else { 1000 }) + $f.confidence }
$fil = $files | Group-Object { $_.sha256 } | ForEach-Object {
        $best = $null
        foreach ($x in $_.Group) { if ($null -eq $best -or (Get-FileScore $x) -gt (Get-FileScore $best)) { $best = $x } }
        $best
    } | Sort-Object { $_.sha256 }

$out = [ordered]@{
    format    = 1
    generated = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    sources   = $sources.ToArray()     # @(List[object]) fails inside a hashtable literal on PowerShell 5.1
    servers   = @($srv | Where-Object { $_ })
    domains   = @($dom | Where-Object { $_ })
    files     = @($fil | Where-Object { $_ })
}
$json = $out | ConvertTo-Json -Depth 5 -Compress
$full = if ([IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path (Get-Location) $OutFile }
[IO.File]::WriteAllText($full, $json, (New-Object Text.UTF8Encoding($false)))
# .NET instead of Get-FileHash: that cmdlet is missing when Windows PowerShell inherits a PowerShell 7 module path
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($full))).Replace('-', '') } finally { $sha.Dispose() }
[IO.File]::WriteAllText("$full.sha256", "$hash  $(Split-Path $full -Leaf)`n", (New-Object Text.ASCIIEncoding))

Write-Host ("{0}: {1} servers, {2} domains, {3} files (ThreatFox {4}{5}, Feodo {6}{7}, MalwareBazaar {8}{9}, LOLDrivers {10}{11}) SHA256 {12}" -f
    $OutFile, @($srv | Where-Object { $_ }).Count, @($dom | Where-Object { $_ }).Count, @($fil | Where-Object { $_ }).Count,
    $tfCount, $(if ($tfNote) { " - $tfNote" }), $fdCount, $(if ($fdNote) { " - $fdNote" }),
    $mbCount, $(if ($mbNote) { " - $mbNote" }), $ldCount, $(if ($ldNote) { " - $ldNote" }), $hash)
