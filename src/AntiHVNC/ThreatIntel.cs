using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace AntiHvnc
{
    /// <summary>
    /// Known attacker (C2) servers from public threat feeds (abuse.ch ThreatFox and Feodo Tracker).
    ///
    /// The list is built once a day by the GitHub workflow threat-intel.yml and published as intel.json on the
    /// "threat-intel" release. The monitor never sends anything about this PC: it only downloads that one file
    /// when the user asks (button or --update-intel) and compares connections against it locally.
    ///
    /// Files next to AntiHVNC.exe:
    ///   intel.json        downloaded list (replaced on update)
    ///   intel.local.json  optional list of your own, same format, never overwritten
    /// </summary>
    public sealed class ThreatIntel
    {
        public const string DefaultUrl = "https://github.com/Tripuan/HVNC-Monitor/releases/download/threat-intel/intel.json";
        public const string FileName = "intel.json";
        public const string LocalFileName = "intel.local.json";
        public const int SupportedFormat = 1;
        public const int StaleDays = 7;
        /// <summary>Entries at or above this confidence are Red; lower ones are Orange.</summary>
        public const int RedConfidence = 75;
        private const long MaxDownloadBytes = 64L * 1024 * 1024;

        // ------------------------------------------------------------------ file format
        [DataContract]
        public sealed class IntelFile
        {
            [DataMember(Name = "format")] public int Format;
            [DataMember(Name = "generated")] public string Generated;
            [DataMember(Name = "sources")] public List<SourceInfo> Sources;
            [DataMember(Name = "servers")] public List<ServerEntry> Servers;
            [DataMember(Name = "domains")] public List<DomainEntry> Domains;
            /// <summary>Known-bad files by SHA256 (MalwareBazaar samples, LOLDrivers drivers). Optional.</summary>
            [DataMember(Name = "files")] public List<FileEntry> Files;
        }

        [DataContract]
        public sealed class FileEntry
        {
            [DataMember(Name = "sha256")] public string Sha256;
            [DataMember(Name = "name")] public string Name;
            [DataMember(Name = "family")] public string Family;
            [DataMember(Name = "source")] public string Source;
            /// <summary>"malware", "malicious-driver" or "vulnerable-driver".</summary>
            [DataMember(Name = "kind")] public string Kind;
            [DataMember(Name = "confidence")] public int Confidence;
            [DataMember(Name = "lastSeen")] public string LastSeen;
            [DataMember(Name = "ref")] public string Ref;
        }

        [DataContract]
        public sealed class SourceInfo
        {
            [DataMember(Name = "name")] public string Name;
            [DataMember(Name = "url")] public string Url;
            [DataMember(Name = "license")] public string License;
            [DataMember(Name = "count")] public int Count;
            [DataMember(Name = "note")] public string Note;
        }

        [DataContract]
        public sealed class ServerEntry
        {
            [DataMember(Name = "ip")] public string Ip;
            /// <summary>0 = any port.</summary>
            [DataMember(Name = "port")] public int Port;
            [DataMember(Name = "family")] public string Family;
            [DataMember(Name = "source")] public string Source;
            [DataMember(Name = "confidence")] public int Confidence;
            [DataMember(Name = "lastSeen")] public string LastSeen;
            [DataMember(Name = "ref")] public string Ref;
        }

        [DataContract]
        public sealed class DomainEntry
        {
            [DataMember(Name = "domain")] public string Domain;
            [DataMember(Name = "family")] public string Family;
            [DataMember(Name = "source")] public string Source;
            [DataMember(Name = "confidence")] public int Confidence;
            [DataMember(Name = "lastSeen")] public string LastSeen;
            [DataMember(Name = "ref")] public string Ref;
        }

        /// <summary>Result of a match: what was found and how serious it is.</summary>
        public sealed class Hit
        {
            public string Level;        // "Red" or "Orange"
            public string Family, Source, Ref, LastSeen, Indicator;
            public int Confidence;
            public string Kind;         // "ip:port", "ip" (same IP, other port), "domain", "malware", "malicious-driver", "vulnerable-driver"
            public string Name;         // file name from the list (files only)

            public string Describe()
            {
                string fam = string.IsNullOrEmpty(Family) ? "malware" : Family;
                string what;
                switch (Kind)
                {
                    case "malware":
                        what = "This exact file is KNOWN MALWARE (" + fam + ") - its SHA256 fingerprint is listed"; break;
                    case "malicious-driver":
                        what = "Known MALICIOUS driver is loaded" + (string.IsNullOrEmpty(Name) ? "" : " (" + Name + ")") +
                               " - malware uses it to hide or to switch off security tools"; break;
                    case "vulnerable-driver":
                        what = "Known VULNERABLE driver is loaded" + (string.IsNullOrEmpty(Name) ? "" : " (" + Name + ")") +
                               " - attackers load drivers like this to switch off security tools; update or remove the software that installed it"; break;
                    case "ip": what = "This IP address is a known " + fam + " server (listed on " + Indicator + ")"; break;
                    case "domain": what = "This host (" + Indicator + ") is a known " + fam + " server"; break;
                    default: what = "Connected to a known " + fam + " command-and-control server (" + Indicator + ")"; break;
                }
                var extra = new List<string>();
                if (!string.IsNullOrEmpty(Source)) extra.Add(Source);
                if (Confidence > 0) extra.Add("confidence " + Confidence + "%");
                if (!string.IsNullOrEmpty(LastSeen)) extra.Add("last seen " + LastSeen);
                return what + (extra.Count > 0 ? " - " + string.Join(", ", extra) : "");
            }
        }

        // ------------------------------------------------------------------ loaded state
        private readonly Dictionary<string, ServerEntry> _ipPort = new Dictionary<string, ServerEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, ServerEntry> _ipAny = new Dictionary<string, ServerEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, DomainEntry> _domains = new Dictionary<string, DomainEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, FileEntry> _files = new Dictionary<string, FileEntry>(StringComparer.OrdinalIgnoreCase);

        public DateTime? Generated { get; private set; }
        public int ServerCount => _ipPort.Count + _ipAny.Count(kv => kv.Value.Port == 0);
        public int DomainCount => _domains.Count;
        public int FileCount => _files.Count;
        /// <summary>Number of malicious / vulnerable driver fingerprints (the driver check only runs when this is &gt; 0).</summary>
        public int DriverCount { get; private set; }
        public bool IsEmpty => _ipPort.Count == 0 && _ipAny.Count == 0 && _domains.Count == 0 && _files.Count == 0;
        public List<SourceInfo> Sources { get; } = new List<SourceInfo>();
        public string LoadError { get; private set; }
        public bool HasLocalList { get; private set; }

        public static readonly ThreatIntel Empty = new ThreatIntel();

        public bool IsStale(DateTime nowUtc) => Generated == null || (nowUtc - Generated.Value).TotalDays > StaleDays;

        /// <summary>One line for the status bar / report, e.g. "Threat data: 1,234 servers, 56 domains, updated 3 h ago".</summary>
        public string StatusText(DateTime nowUtc)
        {
            if (IsEmpty && Generated == null)
                return LoadError != null ? "Threat data: could not be read (" + LoadError + ")" : "Threat data: not downloaded yet";
            string age = Generated == null ? "date unknown" : "updated " + Age(nowUtc - Generated.Value) + " ago";
            string s = string.Format("Threat data: {0:n0} servers, {1:n0} domains, {2:n0} file fingerprints, {3}", ServerCount, DomainCount, FileCount, age);
            if (HasLocalList) s += " + your intel.local.json";
            if (IsStale(nowUtc)) s += " - OUT OF DATE, click Update threat data";
            return s;
        }

        private static string Age(TimeSpan t)
        {
            if (t.TotalMinutes < 1) return "less than a minute";
            if (t.TotalHours < 1) return (int)t.TotalMinutes + " min";
            if (t.TotalDays < 2) return (int)t.TotalHours + " h";
            return (int)t.TotalDays + " days";
        }

        // ------------------------------------------------------------------ parsing
        public static IntelFile ParseFile(string json)
        {
            var ser = new DataContractJsonSerializer(typeof(IntelFile));
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                var f = (IntelFile)ser.ReadObject(ms);
                if (f == null) throw new InvalidDataException("empty file");
                if (f.Format != SupportedFormat) throw new InvalidDataException("unsupported format " + f.Format + " (expected " + SupportedFormat + ")");
                return f;
            }
        }

        /// <summary>Builds a lookup from one or more parsed files. The first file's date is the data date.</summary>
        public static ThreatIntel FromFiles(IntelFile main, IntelFile local = null)
        {
            var ti = new ThreatIntel();
            if (main != null)
            {
                if (DateTime.TryParse(main.Generated, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var g))
                    ti.Generated = g;
                if (main.Sources != null) ti.Sources.AddRange(main.Sources);
                ti.Add(main);
            }
            if (local != null) { ti.Add(local); ti.HasLocalList = true; }
            return ti;
        }

        private void Add(IntelFile f)
        {
            if (f.Servers != null)
                foreach (var s in f.Servers)
                {
                    string ip = NormalizeIp(s.Ip);
                    if (ip == null) continue;
                    s.Ip = ip;
                    if (s.Port > 0 && s.Port < 65536) Keep(_ipPort, ip + "|" + s.Port, s);
                    else s.Port = 0;
                    // also remember the IP alone, so the same server on another port is still noticed
                    if (!_ipAny.TryGetValue(ip, out var cur) || Better(s, cur, preferAnyPort: true)) _ipAny[ip] = s;
                }
            if (f.Domains != null)
                foreach (var d in f.Domains)
                {
                    string dom = NormalizeDomain(d.Domain);
                    if (dom == null) continue;
                    d.Domain = dom;
                    if (!_domains.TryGetValue(dom, out var cur) || d.Confidence > cur.Confidence) _domains[dom] = d;
                }
            if (f.Files != null)
                foreach (var e in f.Files)
                {
                    string h = NormalizeSha256(e.Sha256);
                    if (h == null) continue;
                    e.Sha256 = h;
                    if (e.Kind != "malicious-driver" && e.Kind != "vulnerable-driver") e.Kind = "malware";
                    if (_files.TryGetValue(h, out var cur) && FileSeverity(cur) >= FileSeverity(e)) continue;
                    _files[h] = e;
                }
            DriverCount = _files.Values.Count(e => e.Kind != "malware");
        }

        // malicious beats vulnerable; then higher confidence
        private static int FileSeverity(FileEntry e) => (e.Kind == "vulnerable-driver" ? 0 : 1000) + e.Confidence;

        public static string NormalizeSha256(string h)
        {
            if (string.IsNullOrWhiteSpace(h)) return null;
            h = h.Trim().ToUpperInvariant();
            if (h.Length != 64) return null;
            foreach (char c in h) if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return null;
            return h;
        }

        /// <summary>Checks a file by its SHA256. Malware and malicious drivers are Red (Orange below 75 % confidence),
        /// vulnerable drivers are Orange.</summary>
        public Hit MatchFile(string sha256)
        {
            string h = NormalizeSha256(sha256);
            if (h == null || !_files.TryGetValue(h, out var e)) return null;
            string level = e.Kind == "vulnerable-driver" || e.Confidence < RedConfidence ? "Orange" : "Red";
            return new Hit
            {
                Level = level, Family = e.Family, Source = e.Source, Ref = e.Ref, LastSeen = e.LastSeen,
                Confidence = e.Confidence, Kind = e.Kind, Indicator = h, Name = e.Name
            };
        }

        private static void Keep(Dictionary<string, ServerEntry> map, string key, ServerEntry s)
        {
            if (!map.TryGetValue(key, out var cur) || Better(s, cur, false)) map[key] = s;
        }

        private static bool Better(ServerEntry a, ServerEntry b, bool preferAnyPort)
        {
            if (preferAnyPort && (a.Port == 0) != (b.Port == 0)) return a.Port == 0;
            return a.Confidence > b.Confidence;
        }

        /// <summary>Lower-case, without IPv4-mapped prefix or brackets; null if it is not a usable public address.</summary>
        public static string NormalizeIp(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return null;
            ip = ip.Trim().Trim('[', ']').ToLowerInvariant();
            if (ip.StartsWith("::ffff:") && ip.IndexOf('.') > 0) ip = ip.Substring(7);
            if (!IPAddress.TryParse(ip, out var addr)) return null;
            if (IPAddress.IsLoopback(addr) || addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any)) return null;
            return addr.ToString().ToLowerInvariant();
        }

        public static string NormalizeDomain(string d)
        {
            if (string.IsNullOrWhiteSpace(d)) return null;
            d = d.Trim().TrimEnd('.').ToLowerInvariant();
            if (d.Length < 4 || d.IndexOf('.') < 0 || d.IndexOf(' ') >= 0) return null;
            return d;
        }

        // ------------------------------------------------------------------ matching
        /// <summary>Checks one remote endpoint. <paramref name="host"/> is the DNS name if known (may be null).</summary>
        public Hit Match(string remoteIp, int remotePort, string host)
        {
            string ip = NormalizeIp(remoteIp);
            if (ip != null)
            {
                if (_ipPort.TryGetValue(ip + "|" + remotePort, out var exact))
                    return MakeHit(exact, "ip:port", ip + ":" + remotePort, exact.Confidence);
                if (_ipAny.TryGetValue(ip, out var any))
                {
                    if (any.Port == 0) return MakeHit(any, "ip:port", ip, any.Confidence);
                    // same address, different port: still worth a look, but not proof
                    var h = MakeHit(any, "ip", ip + ":" + any.Port, any.Confidence);
                    h.Level = "Orange";
                    return h;
                }
            }

            string dom = NormalizeDomain(host);
            if (dom != null)
            {
                // exact name, then each parent domain (a.b.evil.com -> b.evil.com -> evil.com)
                for (string d = dom; d != null; d = Parent(d))
                {
                    if (_domains.TryGetValue(d, out var de))
                        return new Hit
                        {
                            Level = de.Confidence >= RedConfidence ? "Red" : "Orange", Family = de.Family, Source = de.Source,
                            Ref = de.Ref, LastSeen = de.LastSeen, Confidence = de.Confidence, Kind = "domain", Indicator = d
                        };
                }
            }
            return null;
        }

        private static string Parent(string d)
        {
            int i = d.IndexOf('.');
            if (i < 0) return null;
            string p = d.Substring(i + 1);
            return p.IndexOf('.') < 0 ? null : p;   // stop at the registrable part, never match a bare TLD
        }

        private static Hit MakeHit(ServerEntry e, string kind, string indicator, int confidence) => new Hit
        {
            Level = confidence >= RedConfidence ? "Red" : "Orange", Family = e.Family, Source = e.Source, Ref = e.Ref,
            LastSeen = e.LastSeen, Confidence = confidence, Kind = kind, Indicator = indicator
        };

        // ------------------------------------------------------------------ files
        /// <summary>Loads intel.json and intel.local.json from <paramref name="dir"/>. Never throws.</summary>
        public static ThreatIntel Load(string dir)
        {
            IntelFile main = null, local = null;
            string error = null;
            try
            {
                string f = Path.Combine(dir, FileName);
                if (File.Exists(f)) main = ParseFile(File.ReadAllText(f, Encoding.UTF8));
            }
            catch (Exception ex) { error = FileName + ": " + ex.Message; }
            try
            {
                string f = Path.Combine(dir, LocalFileName);
                if (File.Exists(f)) local = ParseFile(File.ReadAllText(f, Encoding.UTF8));
            }
            catch (Exception ex) { error = (error == null ? "" : error + "; ") + LocalFileName + ": " + ex.Message; }

            var ti = FromFiles(main, local);
            ti.LoadError = error;
            return ti;
        }

        /// <summary>Change stamp of both files, used to reload only when something changed.</summary>
        public static long Stamp(string dir)
        {
            long s = 0;
            foreach (var n in new[] { FileName, LocalFileName })
            {
                var f = Path.Combine(dir, n);
                if (File.Exists(f)) s ^= File.GetLastWriteTimeUtc(f).Ticks * 31 + new FileInfo(f).Length;
            }
            return s;
        }

        // ------------------------------------------------------------------ automatic update (opt-in in Settings)
        /// <summary>The published list is rebuilt once a day; older than this, it is worth fetching again.</summary>
        public static readonly TimeSpan AutoUpdateMaxAge = TimeSpan.FromHours(24);
        /// <summary>Never try more often than this, whether the last try worked or not (the file may not be newer yet).</summary>
        public static readonly TimeSpan AutoUpdateMinGap = TimeSpan.FromHours(6);

        /// <summary>
        /// Whether the background check should download now: only when turned on, when the data is missing or older
        /// than a day, and when the last attempt (successful or not) is at least 6 hours ago.
        /// </summary>
        public static bool ShouldAutoUpdate(DateTime nowUtc, bool enabled, DateTime? generatedUtc, DateTime? lastAttemptUtc)
        {
            if (!enabled) return false;
            if (lastAttemptUtc.HasValue && nowUtc - lastAttemptUtc.Value < AutoUpdateMinGap) return false;
            return generatedUtc == null || nowUtc - generatedUtc.Value >= AutoUpdateMaxAge;
        }

        /// <summary>Appends one line to logs\intel-update.log. Never throws.</summary>
        public static void LogUpdate(string logDir, string message)
        {
            try
            {
                Directory.CreateDirectory(logDir);
                File.AppendAllText(Path.Combine(logDir, "intel-update.log"),
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message + Environment.NewLine, new UTF8Encoding(false));
            }
            catch (Exception) { }
        }

        public sealed class UpdateResult
        {
            public bool Ok;
            public string Message;
            public ThreatIntel Intel;
        }

        /// <summary>
        /// Downloads intel.json and intel.json.sha256 from <paramref name="url"/>, checks the hash and the format,
        /// and only then replaces the file in <paramref name="dir"/>. On any error the old file is kept.
        /// </summary>
        /// <summary>How often a checksum mismatch is retried, and the wait before each retry.</summary>
        public const int MismatchRetries = 3;
        public static readonly TimeSpan DefaultRetryDelay = TimeSpan.FromSeconds(10);

        public static async Task<UpdateResult> DownloadAsync(string dir, string url = DefaultUrl, HttpMessageHandler handler = null,
                                                             TimeSpan? retryDelay = null)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                using (var http = handler == null ? new HttpClient() : new HttpClient(handler, false))
                {
                    http.Timeout = TimeSpan.FromSeconds(60);
                    http.DefaultRequestHeaders.UserAgent.ParseAdd("HVNC-Monitor/" + typeof(ThreatIntel).Assembly.GetName().Version);

                    // Right after the daily upload, GitHub's download links can serve the new intel.json with the old
                    // .sha256 (or the other way round) for about a minute. A mismatch is therefore retried a few times
                    // before it is treated as a damaged download.
                    byte[] data = null;
                    bool matched = false;
                    for (int attempt = 0; attempt <= MismatchRetries && !matched; attempt++)
                    {
                        if (attempt > 0) await Task.Delay(retryDelay ?? DefaultRetryDelay).ConfigureAwait(false);
                        data = await GetBytes(http, url).ConfigureAwait(false);
                        string shaText = Encoding.ASCII.GetString(await GetBytes(http, url + ".sha256").ConfigureAwait(false));
                        string expected = shaText.Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                        string actual;
                        using (var sha = SHA256.Create()) actual = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
                        matched = string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);
                    }
                    if (!matched)
                        return new UpdateResult
                        {
                            Message = "The threat data did not match its SHA256 checksum, even after several tries. It may be " +
                                      "in the middle of its daily refresh on GitHub - try again in a few minutes. Kept the old threat data."
                        };

                    var parsed = ParseFile(Encoding.UTF8.GetString(data));

                    Directory.CreateDirectory(dir);
                    string target = Path.Combine(dir, FileName), tmp = target + ".download";
                    File.WriteAllBytes(tmp, data);
                    if (File.Exists(target)) File.Replace(tmp, target, null);
                    else File.Move(tmp, target);

                    var ti = Load(dir);
                    return new UpdateResult
                    {
                        Ok = true, Intel = ti,
                        Message = string.Format("Threat data updated: {0:n0} servers, {1:n0} domains, {2:n0} file fingerprints (built {3:yyyy-MM-dd HH:mm} UTC).",
                            ti.ServerCount, ti.DomainCount, ti.FileCount, ti.Generated ?? DateTime.MinValue)
                    };
                }
            }
            catch (Exception ex)
            {
                var inner = ex is AggregateException ? ex.InnerException : ex;
                return new UpdateResult { Message = "Could not update threat data: " + (inner?.Message ?? ex.Message) };
            }
        }

        private static async Task<byte[]> GetBytes(HttpClient http, string url)
        {
            using (var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false))
            {
                if (!resp.IsSuccessStatusCode) throw new HttpRequestException((int)resp.StatusCode + " " + resp.ReasonPhrase + " for " + url);
                if (resp.Content.Headers.ContentLength > MaxDownloadBytes) throw new InvalidDataException("file too large");
                using (var s = await resp.Content.ReadAsStreamAsync().ConfigureAwait(false))
                using (var ms = new MemoryStream())
                {
                    var buf = new byte[81920];
                    int n;
                    while ((n = await s.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false)) > 0)
                    {
                        ms.Write(buf, 0, n);
                        if (ms.Length > MaxDownloadBytes) throw new InvalidDataException("file too large");
                    }
                    return ms.ToArray();
                }
            }
        }
    }
}
