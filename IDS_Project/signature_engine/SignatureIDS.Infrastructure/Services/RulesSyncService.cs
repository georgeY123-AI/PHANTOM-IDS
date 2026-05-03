using Microsoft.Extensions.Options;
using MongoDB.Driver;
using SignatureIDS.Core.Configuration;
using SignatureIDS.Core.Domain.Entity;
using SignatureIDS.Core.ServiceContracts;
using SignatureIDS.Core.ServiceContracts.Repositories;
using SignatureIDS.Infrastructure.Data;
using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace SignatureIDS.Infrastructure.Services
{
    /// <inheritdoc cref="IRulesSyncService"/>
    public class RulesSyncService : IRulesSyncService
    {
        private readonly HttpClient _http;
        private readonly IRulesRepository _repo;
        private readonly MongoDbContext _context;
        private readonly DetectionSettings _settings;

        private const string RulesUrl = "https://rules.emergingthreats.net/open/snort-2.9.0/emerging.rules.tar.gz";
        private const int SyncIntervalDays = 7;

        public RulesSyncService(HttpClient http, IRulesRepository repo, MongoDbContext context,
            IOptions<DetectionSettings> settings)
        {
            _http = http;
            _repo = repo;
            _context = context;
            _settings = settings.Value;
        }

        public async Task SyncNowAsync(CancellationToken ct = default)
        {
            var metadata = await _context.SyncMetadata
                .Find(m => m.Id == "rules_sync")
                .FirstOrDefaultAsync(ct);

            if (metadata is not null && (DateTime.UtcNow - metadata.LastSyncedAt).TotalDays < SyncIntervalDays)
                return;

            var tempFile = Path.Combine(Path.GetTempPath(), $"emerging.rules.{Guid.NewGuid():N}.tar.gz");

            try
            {
                using (var response = await _http.GetAsync(RulesUrl, HttpCompletionOption.ResponseHeadersRead, ct))
                {
                    response.EnsureSuccessStatusCode();
                    await using var httpStream = await response.Content.ReadAsStreamAsync(ct);
                    await using var fileStream = File.Create(tempFile);
                    await httpStream.CopyToAsync(fileStream, ct);
                }

                // First pass: parse classification config files
                var classifications = new Dictionary<string, (string Description, int Priority)>();
                await using (var compressed1 = File.OpenRead(tempFile))
                await using (var gzip1 = new GZipStream(compressed1, CompressionMode.Decompress))
                {
                    using var tar1 = new TarReader(gzip1);
                    TarEntry? entry1;
                    while ((entry1 = await tar1.GetNextEntryAsync(copyData: false, ct)) != null)
                    {
                        if (entry1.EntryType != TarEntryType.RegularFile) continue;
                        if (!entry1.Name.EndsWith(".config", StringComparison.OrdinalIgnoreCase)) continue;
                        if (entry1.DataStream is null) continue;

                        using var reader1 = new StreamReader(entry1.DataStream, Encoding.UTF8);
                        string? line1;
                        while ((line1 = await reader1.ReadLineAsync(ct)) is not null)
                        {
                            var cls = ParseClassification(line1);
                            if (cls is not null)
                                classifications[cls.Value.ShortName] = (cls.Value.Description, cls.Value.Priority);
                        }
                    }
                }

                // Second pass: parse rules and enrich with classification data
                var allowedFiles = _settings.EnabledRuleFiles.Length > 0
                    ? new HashSet<string>(_settings.EnabledRuleFiles, StringComparer.OrdinalIgnoreCase)
                    : null; // null = import all

                await using var compressed = File.OpenRead(tempFile);
                await using var gzip = new GZipStream(compressed, CompressionMode.Decompress);
                using var tar = new TarReader(gzip);

                var batch = new List<Rule>(1000);

                TarEntry? entry;
                while ((entry = await tar.GetNextEntryAsync(copyData: false, ct)) != null)
                {
                    if (entry.EntryType != TarEntryType.RegularFile || !entry.Name.EndsWith(".rules")) continue;
                    if (!entry.Name.EndsWith(".rules", StringComparison.OrdinalIgnoreCase)) continue;
                    if (entry.DataStream is null) continue;

                    var fileName = Path.GetFileName(entry.Name);
                    if (allowedFiles is not null && !allowedFiles.Contains(fileName)) continue;

                    using var reader = new StreamReader(entry.DataStream, Encoding.UTF8);
                    string? line;
                    while ((line = await reader.ReadLineAsync(ct)) is not null)
                    {
                        var rule = ParseRule(line, classifications);
                        if (rule is null) continue;

                        batch.Add(rule);

                        if (batch.Count == 1000)
                        {
                            await _repo.BulkUpsertAsync(batch);
                            batch.Clear();
                        }
                    }
                }

                if (batch.Count > 0)
                    await _repo.BulkUpsertAsync(batch);
            }
            finally
            {
                if (File.Exists(tempFile))
                    File.Delete(tempFile);
            }

            await _context.SyncMetadata.ReplaceOneAsync(
                m => m.Id == "rules_sync",
                new SyncMetadata { Id = "rules_sync", LastSyncedAt = DateTime.UtcNow },
                new ReplaceOptions { IsUpsert = true },
                ct);
        }

        private static readonly Dictionary<string, string> SnortPortVars = new()
        {
            ["$HTTP_PORTS"]   = "80,8080,8443,443,8000,8888",
            ["$SQL_PORTS"]    = "1433,1434,3306,5432,27017",
            ["$SMTP_PORTS"]   = "25,587,465",
            ["$FTP_PORTS"]    = "21",
            ["$SSH_PORTS"]    = "22",
            ["$TELNET_PORTS"] = "23",
            ["$DNS_PORTS"]    = "53",
        };

        /// <summary>
        /// Resolves a Snort port token to a comma-separated list of literal port numbers.
        /// Handles named variables (e.g. <c>$HTTP_PORTS</c>), port groups (e.g. <c>[$HTTP_PORTS,8443]</c>),
        /// and negated ports (e.g. <c>!80</c> → <c>"any"</c> to avoid false negatives).
        /// </summary>
        private static string ResolvePortVar(string port)
        {
            if (SnortPortVars.TryGetValue(port, out var resolved))
                return resolved;

            // Negated port e.g. !80 — treat as any to avoid false negatives
            if (port.StartsWith('!')) return "any";

            // Port group e.g. [$HTTP_PORTS,8443] — resolve each part
            if (port.StartsWith('[') && port.EndsWith(']'))
            {
                var parts = port[1..^1].Split(',')
                    .Select(p => p.Trim())
                    .Where(p => !p.StartsWith('!')) // skip negated entries
                    .Select(p => SnortPortVars.TryGetValue(p, out var r) ? r : p);
                return string.Join(',', parts);
            }

            return port;
        }

        /// <summary>
        /// Parses a single <c>config classification:</c> line from a Snort config file.
        /// Returns the shortname, description, and priority, or <c>null</c> if the line is not a classification entry.
        /// </summary>
        private static (string ShortName, string Description, int Priority)? ParseClassification(string line)
        {
            line = line.Trim();
            var match = Regex.Match(line, @"^config\s+classification\s*:\s*([\w-]+)\s*,\s*([^,]+)\s*,\s*(\d+)");
            if (!match.Success) return null;

            return (
                match.Groups[1].Value.Trim(),
                match.Groups[2].Value.Trim(),
                int.Parse(match.Groups[3].Value.Trim())
            );
        }

        /// <summary>
        /// Parses a single Snort rule line into a <see cref="Rule"/> entity.
        /// Resolves port variables, enriches with classification data, and returns <c>null</c>
        /// for comment lines, disabled rules, or lines missing a valid SID.
        /// </summary>
        private static Rule? ParseRule(string line, Dictionary<string, (string Description, int Priority)> classifications)
        {
            line = line.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) return null;
            if (!line.StartsWith("alert")) return null;

            var sidMatch = Regex.Match(line, @"\bsid\s*:\s*(\d+)\s*;");
            if (!sidMatch.Success) return null;
            int sid = int.Parse(sidMatch.Groups[1].Value);

            var msgMatch = Regex.Match(line, @"\bmsg\s*:\s*""([^""]+)""");
            string msg = msgMatch.Success ? msgMatch.Groups[1].Value : string.Empty;

            var headerMatch = Regex.Match(line, @"^alert\s+(\w+)\s+\S+\s+(\S+)\s+->\s+\S+\s+(\S+)");
            string proto   = headerMatch.Success ? headerMatch.Groups[1].Value : string.Empty;
            string srcPort = ResolvePortVar(headerMatch.Success ? headerMatch.Groups[2].Value : "any");
            string dstPort = ResolvePortVar(headerMatch.Success ? headerMatch.Groups[3].Value : "any");

            var contentMatch = Regex.Match(line, @"\bcontent\s*:\s*""([^""]+)""");
            string? content = contentMatch.Success ? contentMatch.Groups[1].Value : null;

            bool nocase  = Regex.IsMatch(line, @"\bnocase\s*;");
            bool httpUri = Regex.IsMatch(line, @"\bhttp_uri\s*;");

            var revMatch = Regex.Match(line, @"\brev\s*:\s*(\d+)\s*;");
            int rev = revMatch.Success ? int.Parse(revMatch.Groups[1].Value) : 0;

            var classtypeMatch = Regex.Match(line, @"\bclasstype\s*:\s*([\w-]+)\s*;");
            string? category = classtypeMatch.Success ? classtypeMatch.Groups[1].Value : null;

            string? classDescription = null;
            int? priority = null;
            if (category is not null && classifications.TryGetValue(category, out var cls))
            {
                classDescription = cls.Description;
                priority = cls.Priority;
            }

            return new Rule
            {
                Sid              = sid,
                Msg              = msg,
                Proto            = proto,
                SrcPort          = srcPort,
                DstPort          = dstPort,
                Content          = content,
                Nocase           = nocase   ? true : null,
                HttpUri          = httpUri  ? true : null,
                Rev              = rev,
                Category         = category,
                ClassDescription = classDescription,
                Priority         = priority,
                Enable           = true
            };
        }
    }
}
