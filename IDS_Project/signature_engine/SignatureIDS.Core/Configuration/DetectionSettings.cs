namespace SignatureIDS.Core.Configuration
{
    /// <summary>
    /// Detection tuning settings loaded from the <c>Detection</c> section of <c>appsettings.json</c>.
    /// Use these to suppress known false positives without modifying rules or redeploying.
    /// </summary>
    public class DetectionSettings
    {
        /// <summary>
        /// IP addresses or CIDR subnets to exclude from detection entirely.
        /// Any packet whose source or destination matches an entry is silently dropped.
        /// Supports exact IPs (<c>"192.168.1.1"</c>) and CIDR notation (<c>"192.168.1.0/24"</c>).
        /// </summary>
        public string[] WhitelistedIps { get; set; } = [];

        /// <summary>
        /// Snort SIDs to suppress. Rules with these IDs are skipped even when their
        /// protocol and content match the packet. Use this to silence persistent false
        /// positives for specific rules in your environment.
        /// </summary>
        public int[] SuppressedSids { get; set; } = [];

        /// <summary>
        /// Only dispatch alerts with priority equal to or lower than this value.
        /// 1 = P1 only, 2 = P1+P2, 3 = P1+P2+P3, 0 = all (default).
        /// </summary>
        public int AlertSeverityThreshold { get; set; } = 0;

        /// <summary>
        /// Emerging Threats rule filenames to import during sync.
        /// Only files whose name matches an entry are parsed.
        /// An empty array means "import all".
        /// </summary>
        public string[] EnabledRuleFiles { get; set; } =
        [
            "emerging-malware.rules",
            "emerging-trojan.rules",
            "emerging-exploit.rules",
            "emerging-scan.rules",
            "emerging-dos.rules",
            "emerging-web_server.rules",
            "emerging-web_client.rules",
            "emerging-dns.rules",
            "emerging-smtp.rules",
            "emerging-ftp.rules",
            "emerging-shellcode.rules"
        ];
    }
}
