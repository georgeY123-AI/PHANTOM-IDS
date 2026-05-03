namespace SignatureIDS.Core.DTO.Detection;

/// <summary>
/// 50 numeric features computed from an 8-second packet window.
/// Matches dd1_fixed.py v3 FINAL_FEATURES exactly.
///
/// Layout:
///   [0-9]   Core packet stats (10)
///   [10-11] Timing and volume (2)
///   [12-29] Flow direction stats (18)
///   [30-41] Behavioral discriminators — NEW (12)
///   [42-47] ARP-specific — NEW (6)
///   [48-49] Epsilon (2)
/// </summary>
public class FlowFeatures
{
    // ── Core packet stats (10) ──────────────────────────────────
    public int HeaderLength { get; set; }
    public int ProtocolType { get; set; }       // IANA: TCP=6, UDP=17, ICMP=1
    public int TimeToLive { get; set; }         // first packet's TTL
    public double Rate { get; set; }            // packets/second

    public int FinFlagNumber { get; set; }
    public int SynFlagNumber { get; set; }
    public int RstFlagNumber { get; set; }
    public int PshFlagNumber { get; set; }
    public int AckFlagNumber { get; set; }

    public double TotSum { get; set; }          // total bytes

    // ── Timing & volume (2) ─────────────────────────────────────
    public double Iat { get; set; }             // mean inter-arrival time (seconds)
    public int Number { get; set; }             // total packet count

    // ── Flow direction stats (18) ───────────────────────────────
    public int DestinationPort { get; set; }
    public int ConnectionAttempts { get; set; } // SYN count in forward direction

    public double FwdPacketLengthMax { get; set; }
    public double FwdPacketLengthMean { get; set; }
    public double BwdPacketLengthMax { get; set; }
    public double BwdPacketLengthMean { get; set; }
    public double MinPacketLength { get; set; }
    public double MaxPacketLength { get; set; }
    public double FwdHeaderLength { get; set; }
    public double BwdHeaderLength { get; set; }
    public double InitWinBytesForward { get; set; }
    public double InitWinBytesBackward { get; set; }

    public double FlowDuration { get; set; }    // microseconds
    public double TotalLengthOfFwdPackets { get; set; }
    public double TotalLengthOfBwdPackets { get; set; }
    public double FwdPacketss { get; set; }     // forward packets/second
    public double BwdPacketss { get; set; }     // backward packets/second
    public double AveragePacketSize { get; set; }

    // ── Behavioral discriminators — NEW (12) ────────────────────
    public double DstPortEntropy { get; set; }          // Shannon entropy of dst ports
    public int UniqueDstPorts { get; set; }              // count of unique dst ports
    public double SynAckRatio { get; set; }              // SYN / (ACK + 1)
    public double HandshakeCompleteRatio { get; set; }   // SYN+ACK / (SYN + 1)
    public double RstRate { get; set; }                  // RST packets/second
    public double SmallPktRatio { get; set; }            // % packets < 100 bytes
    public double PayloadSizeEntropy { get; set; }       // Shannon entropy of pkt sizes
    public int PktBurstCount { get; set; }               // bursts (>10 pkts in 0.1s)
    public double FlowIdleRatio { get; set; }            // idle_time / duration
    public double RetransmissionRate { get; set; }       // duplicate SEQ / total
    public double AvgTtlDeviation { get; set; }          // std dev of TTL values
    public int FlagDiversity { get; set; }               // unique TCP flag combos

    // ── ARP-specific — NEW (6) ──────────────────────────────────
    public int ArpGratuitousCount { get; set; }          // sender_ip == target_ip
    public int ArpDuplicateIpCount { get; set; }         // IP claimed by >1 MAC
    public int ArpReplyNoRequest { get; set; }           // unsolicited replies
    public int ArpMacIpChanges { get; set; }             // MAC-IP binding changes
    public int ArpRequestStorm { get; set; }             // max requests from 1 src
    public double ArpFluxScore { get; set; }             // weighted composite anomaly

    // ── Epsilon (2) ─────────────────────────────────────────────
    public double Epsilon1ArpReplyRatio { get; set; }    // replies / (requests + 1)
    public double Epsilon2SenderIpDensity { get; set; }  // unique_IPs / total_ARP
}
