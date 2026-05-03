using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SignatureIDS.Core.Configuration;
using SignatureIDS.Core.Domain.Entity;
using SignatureIDS.Core.DTO.Detection;
using SignatureIDS.Core.ServiceContracts;
using SignatureIDS.Core.ServiceContracts.Repositories;
using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace SignatureIDS.Infrastructure.Services
{
    /// <inheritdoc cref="ISignatureDetectionService"/>
    public class SignatureDetectionService : ISignatureDetectionService
    {
        private const string CacheKey = "rules";
        private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(30);

        private readonly IRulesRepository _repository;
        private readonly IMemoryCache _cache;
        private readonly ILogger<SignatureDetectionService> _logger;
        private readonly HashSet<string> _whitelistedIps;
        private readonly List<IPNetwork> _whitelistedNetworks = [];
        private readonly HashSet<int> _suppressedSids;

        public SignatureDetectionService(IRulesRepository repository, IMemoryCache cache, ILogger<SignatureDetectionService> logger, IOptions<DetectionSettings> settings)
        {
            _repository = repository;
            _cache = cache;
            _logger = logger;

            _whitelistedIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _suppressedSids = new HashSet<int>(settings.Value.SuppressedSids);

            foreach (var entry in settings.Value.WhitelistedIps)
            {
                if (entry.Contains('/'))
                    _whitelistedNetworks.Add(IPNetwork.Parse(entry));
                else
                    _whitelistedIps.Add(entry);
            }

        }

        public async Task<DetectionResult?> DetectAsync(PacketHeaders packet)
        {
            if (IsWhitelisted(packet.SrcIp) || IsWhitelisted(packet.DstIp))
                return null;

            var rules = await GetRulesAsync();

            foreach (var rule in rules)
            {
                // Skip port-only rules — they have no payload check and fire on any
                // traffic that touches a matching port, causing false positives and
                // suppressing the ML layer by clearing the packet buffer prematurely.
                if (rule.Content is null) continue;

                if (_suppressedSids.Contains(rule.Sid)) continue;

                if (!MatchesProtocol(rule, packet)) continue;
                if(!MatchesContent(rule, packet)) continue;

                return new DetectionResult
                {
                    IsMatch = true,
                    MatchedRule = rule
                };
            }

            return null;
        }

        /// <summary>
        /// Returns <c>true</c> if the given IP is in the whitelist — either as an exact match
        /// or falling within a whitelisted CIDR subnet.
        /// </summary>
        private bool IsWhitelisted(string? ip)
        {
            if (ip is null) return false;
            if (_whitelistedIps.Contains(ip)) return true;
            if (_whitelistedNetworks.Count > 0 && IPAddress.TryParse(ip, out var addr))
                return _whitelistedNetworks.Any(n => n.Contains(addr));
            return false;
        }

        /// <summary>Returns all enabled rules, serving from the in-process cache when available.</summary>
        private async Task<List<Rule>> GetRulesAsync()
        {
            if (_cache.TryGetValue(CacheKey, out List<Rule>? rules) && rules is not null)
            {
                _logger.LogDebug("Rules retrieved from cache.");
                return rules;
            }
            _logger.LogInformation("Rules not found in cache. Fetching from repository...");
            rules = await _repository.GetAllEnabledAsync();
            _cache.Set(CacheKey, rules, CacheTtl);
            _logger.LogInformation("Rules cached for {CacheTtl} minutes.", CacheTtl.TotalMinutes);
            return rules;
        }

        /// <summary>Returns <c>true</c> if the rule protocol matches the packet. Snort <c>"any"</c> and <c>"ip"</c> match all traffic.</summary>
        private static bool MatchesProtocol(Rule rule, PacketHeaders packet)
        {
            if (rule.Proto == "any") return true;
            if (rule.Proto == "ip") return true; // Snort "ip" matches all IP traffic
            return string.Equals(rule.Proto, packet.Protocol, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Returns <c>true</c> if both source and destination ports satisfy the rule's port constraints.</summary>
        private static bool MatchesPort(Rule rule, PacketHeaders packet)
        {
            return MatchesPortValue(rule.SrcPort, packet.SrcPort)
                && MatchesPortValue(rule.DstPort, packet.DstPort);
        }

        /// <summary>
        /// Checks whether <paramref name="packetPort"/> satisfies <paramref name="rulePort"/>.
        /// Supports <c>"any"</c>, comma-separated lists, and colon-delimited ranges (e.g. <c>"1024:65535"</c>).
        /// </summary>
        private static bool MatchesPortValue(string rulePort, int? packetPort)
        {
            if (rulePort == "any") return true;

            foreach (var part in rulePort.Split(','))
            {
                var token = part.Trim();

                if (token.Contains(':'))
                {
                    var range = token.Split(':');
                    if (range.Length == 2
                        && int.TryParse(range[0], out int start)
                        && int.TryParse(range[1], out int end)
                        && packetPort >= start && packetPort <= end)
                        return true;
                }
                else if (int.TryParse(token, out int port) && packetPort == port)
                {
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Returns <c>true</c> if the packet payload contains the rule's content string.
        /// Respects the <c>nocase</c> modifier. Returns <c>true</c> when the rule has no content constraint.
        /// </summary>
        private static bool MatchesContent(Rule rule, PacketHeaders packet)
        {
            if (rule.Content is null) return true;
            if (packet.Payload.Length == 0) return false;

            // Resolve hex notation e.g. |0d 0a| → actual bytes
            var content = ResolveHexContent(rule.Content);

            var payload = Encoding.Latin1.GetString(packet.Payload);

            return rule.Nocase == true
                ? payload.Contains(content, StringComparison.OrdinalIgnoreCase)
                : payload.Contains(content, StringComparison.Ordinal);
        }

        /// <summary>
        /// Converts Snort hex byte notation (<c>|0d 0a|</c>) within a content string to the corresponding characters,
        /// so they can be matched against the raw packet payload using standard string comparison.
        /// </summary>
        /// <summary>
        /// Converts Snort hex byte notation (<c>|0d 0a|</c>) within a content string to the corresponding characters,
        /// so they can be matched against the raw packet payload using standard string comparison.
        /// Returns the original hex group unchanged if any token cannot be parsed as a single byte.
        /// </summary>
        private static string ResolveHexContent(string content)
        {
            return Regex.Replace(content, @"\|([0-9a-fA-F\s]+)\|", match =>
            {
                var tokens = match.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var chars = new char[tokens.Length];
                for (int i = 0; i < tokens.Length; i++)
                {
                    if (!int.TryParse(tokens[i], System.Globalization.NumberStyles.HexNumber, null, out int value)
                        || value < 0 || value > 255)
                        return match.Value; // malformed token — leave original notation, skip this rule's hex match
                    chars[i] = (char)value;
                }
                return new string(chars);
            });
        }
    }
}