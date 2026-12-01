#requires -Version 5.1
<#
.SYNOPSIS
    Builds intel.json (known attacker / C2 servers) for HVNC Monitor from public abuse.ch feeds.

.DESCRIPTION
    Sources (both CC0, https://abuse.ch):
      - ThreatFox      IOCs of the last N days: ip:port and domain C2 indicators. Needs a free Auth-Key
                       from https://auth.abuse.ch/ in the environment variable ABUSECH_AUTH_KEY.
      - Feodo Tracker  botnet C2 IP blocklist (no key needed).

    If the key is missing or ThreatFox fails, the file is still built from Feodo Tracker and the
    ThreatFox source entry says why (the workflow turns that into a warning).

    Output format (format 1), read by src\AntiHVNC\ThreatIntel.cs:
      { "format": 1, "generated": "<UTC ISO>", "sources": [...],
        "servers": [ { "ip", "port", "family", "source", "confidence", "lastSeen", "ref" } ],
        "domains": [ { "domain", "family", "source", "confidence", "lastSeen", "ref" } ] }

.EXAMPLE
    $env:ABUSECH_AUTH_KEY = '<key>'; .\tools\Build-ThreatIntel.ps1 -OutFile intel.json
#>
[CmdletBinding()]
param(
    [string]$OutFile = 'intel.json',
    [ValidateRange(1, 7)][int]$Days = 7,
    [ValidateRange(0, 100)][int]$MinConfidence = 50,
    # mainly for tests: read the feeds from local files instead of downloading them
    [string]$ThreatFoxFile,
    [string]$FeodoFile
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

$servers = New-Object System.Collections.Generic.List[object]
$domains = New-Object System.Collections.Generic.List[object]
$sources = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------- ThreatFox
$tfNote = $null; $tfCount = 0
try {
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

if ($servers.Count -eq 0 -and $domains.Count -eq 0) { throw 'No data from any source - not writing an empty file.' }

# ---------------------------------------------------------------- de-duplicate and write
$srv = $servers | Group-Object { "$($_.ip)|$($_.port)" } | ForEach-Object { $_.Group | Sort-Object { $_.confidence } -Descending | Select-Object -First 1 } |
    Sort-Object { $_.ip }, { $_.port }
$dom = $domains | Group-Object { $_.domain } | ForEach-Object { $_.Group | Sort-Object { $_.confidence } -Descending | Select-Object -First 1 } |
    Sort-Object { $_.domain }

$out = [ordered]@{
    format    = 1
    generated = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    sources   = $sources.ToArray()     # @(List[object]) fails inside a hashtable literal on PowerShell 5.1
    servers   = @($srv | Where-Object { $_ })
    domains   = @($dom | Where-Object { $_ })
}
$json = $out | ConvertTo-Json -Depth 5 -Compress
$full = if ([IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path (Get-Location) $OutFile }
[IO.File]::WriteAllText($full, $json, (New-Object Text.UTF8Encoding($false)))
# .NET instead of Get-FileHash: that cmdlet is missing when Windows PowerShell inherits a PowerShell 7 module path
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($full))).Replace('-', '') } finally { $sha.Dispose() }
[IO.File]::WriteAllText("$full.sha256", "$hash  $(Split-Path $full -Leaf)`n", (New-Object Text.ASCIIEncoding))

Write-Host ("{0}: {1} servers, {2} domains (ThreatFox {3}{4}, Feodo {5}{6}) SHA256 {7}" -f $OutFile, @($srv).Count, @($dom).Count,
    $tfCount, $(if ($tfNote) { " - $tfNote" }), $fdCount, $(if ($fdNote) { " - $fdNote" }), $hash)
