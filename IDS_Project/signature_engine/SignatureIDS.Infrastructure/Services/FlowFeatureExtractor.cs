using SignatureIDS.Core.DTO.Detection;
using SignatureIDS.Core.ServiceContracts;

namespace SignatureIDS.Infrastructure.Services;

/// <summary>
/// Extracts 50 ML features from an 8-second packet window.
/// Matches dd1_fixed.py v3 feature computation exactly.
///
/// New in v3:
///   - 12 behavioral discriminators (entropy, ratios, burst detection)
///   - 6 ARP-specific features (gratuitous, duplicate IP, unsolicited reply, etc.)
///   - Removed: ece/cwr flags, HTTP/HTTPS/DNS/SSH/TCP/UDP/ARP/ICMP binaries,
///     IGMP/IPv/LLC, AVG/Min/Max/Std/Variance duplicates, flow_bytess,
///     bwd_psh_flags, act_data_pkt_fwd, fwd/bwd_packet_length_min, packet_length_mean
/// </summary>
public class FlowFeatureExtractor : IFlowFeatureExtractor
{
    public FlowFeatures Extract(IReadOnlyList<PacketHeaders> packets)
    {
        if (packets.Count == 0)
            return new FlowFeatures();

        var sorted = packets.OrderBy(p => p.Timestamp).ToList();
        var first = sorted[0];
        string srcIp = first.SrcIp;

        // Split into forward (same src as first packet) and backward
        var fwd = sorted.Where(p => p.SrcIp == srcIp).ToList();
        var bwd = sorted.Where(p => p.SrcIp != srcIp).ToList();

        // Packet lengths
        var allLengths = sorted.Select(p => (double)p.PacketLength).ToList();
        var fwdLengths = fwd.Select(p => (double)p.PacketLength).ToList();
        var bwdLengths = bwd.Select(p => (double)p.PacketLength).ToList();

        double totSum = allLengths.Sum();
        double minPkt = allLengths.Count > 0 ? allLengths.Min() : 0;
        double maxPkt = allLengths.Count > 0 ? allLengths.Max() : 0;

        // Timestamps and duration
        var timestamps = sorted.Select(p => p.Timestamp).ToList();
        double flowDurationSec = (timestamps.Last() - timestamps.First()).TotalSeconds;
        double flowDurationMicro = flowDurationSec * 1_000_000;

        // IAT — mean inter-arrival time
        double iat = 0;
        var iatValues = new List<double>();
        if (timestamps.Count > 1)
        {
            for (int i = 1; i < timestamps.Count; i++)
                iatValues.Add((timestamps[i] - timestamps[i - 1]).TotalSeconds);
            iat = iatValues.Average();
        }

        // Rates
        double rate = flowDurationSec > 0 ? sorted.Count / flowDurationSec : 0;
        double fwdPacketss = flowDurationSec > 0 ? fwd.Count / flowDurationSec : 0;
        double bwdPacketss = flowDurationSec > 0 ? bwd.Count / flowDurationSec : 0;

        // Flag counts
        int finCount = sorted.Count(p => p.FinFlag);
        int synCount = sorted.Count(p => p.SynFlag);
        int rstCount = sorted.Count(p => p.RstFlag);
        int pshCount = sorted.Count(p => p.PshFlag);
        int ackCount = sorted.Count(p => p.AckFlag);

        // Protocol type
        string proto = first.Protocol.ToUpperInvariant();
        int protocolType = proto switch { "TCP" => 6, "UDP" => 17, "ICMP" => 1, _ => 0 };

        int dstPort = first.DstPort ?? 0;

        // Header lengths
        double fwdHeaderLen = fwd.Count > 0 ? fwd.Sum(p => (double)p.HeaderLength) : 0;
        double bwdHeaderLen = bwd.Count > 0 ? bwd.Sum(p => (double)p.HeaderLength) : 0;

        // Window sizes
        double initWinFwd = fwd.Count > 0 ? fwd[0].WindowSize ?? 0 : 0;
        double initWinBwd = bwd.Count > 0 ? bwd[0].WindowSize ?? 0 : 0;

        // Connection attempts (SYN in forward direction)
        int connectionAttempts = fwd.Count(p => p.SynFlag);

        // ════════════════════════════════════════════════════════════
        // NEW: 12 Behavioral discriminators
        // ════════════════════════════════════════════════════════════

        // 1. dst_port_entropy — Shannon entropy of destination ports
        var dstPorts = sorted
            .Where(p => p.DstPort.HasValue)
            .Select(p => p.DstPort!.Value)
            .ToList();
        double dstPortEntropy = ShannonEntropy(dstPorts);

        // 2. unique_dst_ports
        int uniqueDstPorts = dstPorts.Distinct().Count();

        // 3. syn_ack_ratio — SYN / (ACK + 1)
        double synAckRatio = synCount / (double)(ackCount + 1);

        // 4. handshake_complete_ratio — SYN+ACK responses / (pure SYN + 1)
        int pureSyn = sorted.Count(p => p.SynFlag && !p.AckFlag);
        int synAck = sorted.Count(p => p.SynFlag && p.AckFlag);
        double handshakeCompleteRatio = synAck / (double)(pureSyn + 1);

        // 5. rst_rate — RST/second
        double rstRate = flowDurationSec > 0 ? rstCount / flowDurationSec : 0;

        // 6. small_pkt_ratio — fraction of packets < 100 bytes
        int smallPktCount = allLengths.Count(l => l < 100);
        double smallPktRatio = sorted.Count > 0 ? smallPktCount / (double)sorted.Count : 0;

        // 7. payload_size_entropy — Shannon entropy of packet sizes
        var pktSizes = allLengths.Select(l => (int)l).ToList();
        double payloadSizeEntropy = ShannonEntropy(pktSizes);

        // 8. pkt_burst_count — bursts of >10 packets in 0.1s window
        int pktBurstCount = 0;
        if (timestamps.Count > 10)
        {
            int i = 0;
            while (i < timestamps.Count)
            {
                int j = i;
                while (j < timestamps.Count &&
                       (timestamps[j] - timestamps[i]).TotalSeconds <= 0.1)
                    j++;
                if (j - i > 10) { pktBurstCount++; i = j; }
                else i++;
            }
        }

        // 9. flow_idle_ratio — gaps > 1s / total duration
        double idleTime = 0;
        if (iatValues.Count > 0)
            idleTime = iatValues.Where(v => v > 1.0).Sum();
        double flowIdleRatio = flowDurationSec > 0 ? idleTime / flowDurationSec : 0;

        // 10. retransmission_rate — not directly available from PacketHeaders
        //     (no SEQ number in PacketHeaders). Set to 0 — ML model will use other features.
        double retransmissionRate = 0;

        // 11. avg_ttl_deviation — not available in PacketHeaders (TTL not captured by SharpPcap).
        //     Set to 0.
        double avgTtlDeviation = 0;

        // 12. flag_diversity — unique TCP flag combinations
        var flagCombos = sorted
            .Where(p => p.Protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase))
            .Select(p => FlagHash(p))
            .Distinct()
            .Count();

        // ════════════════════════════════════════════════════════════
        // NEW: 6 ARP-specific features
        // ════════════════════════════════════════════════════════════
        var arpPackets = sorted
            .Where(p => p.Protocol.Equals("ARP", StringComparison.OrdinalIgnoreCase))
            .ToList();

        int arpGratuitous = 0, arpReplyNoReq = 0, arpReqStorm = 0;
        int arpDupIp = 0, arpMacIpChanges = 0;
        double arpFluxScore = 0;
        double epsilon1 = 0, epsilon2 = 0;

        if (arpPackets.Count > 0)
        {
            // Gratuitous: src_ip == dst_ip (announces itself)
            arpGratuitous = arpPackets.Count(p => p.SrcIp == p.DstIp);

            // Reply with no matching request (simplified: replies where we didn't see a request for that IP)
            var requestTargets = new HashSet<string>(
                arpPackets.Where(p => !p.IsArpReply).Select(p => p.DstIp));
            arpReplyNoReq = arpPackets.Count(p => p.IsArpReply && !requestTargets.Contains(p.SrcIp));

            // Duplicate IPs: IPs claimed by >1 source MAC (approximated by >1 unique SrcIp for same DstIp)
            var ipToSources = arpPackets.GroupBy(p => p.SrcIp).Select(g => g.Key).ToList();
            // For proper MAC tracking we'd need MAC address in PacketHeaders.
            // Approximate: count unique SrcIp values claiming to be ARP sources
            arpDupIp = 0; // requires MAC — not in PacketHeaders

            // Request storm: max ARP requests from any single source
            var reqBySrc = arpPackets.Where(p => !p.IsArpReply)
                .GroupBy(p => p.SrcIp)
                .Select(g => g.Count())
                .ToList();
            arpReqStorm = reqBySrc.Count > 0 ? reqBySrc.Max() : 0;

            // MAC-IP changes: not directly available without MAC in PacketHeaders
            arpMacIpChanges = 0;

            // Flux score
            arpFluxScore = arpGratuitous * 3.0 + arpDupIp * 5.0 +
                           arpReplyNoReq * 2.0 + arpMacIpChanges * 4.0 +
                           (arpReqStorm > 5 ? arpReqStorm / 10.0 : 0);

            // Epsilon
            int arpReplies = arpPackets.Count(p => p.IsArpReply);
            int arpRequests = arpPackets.Count - arpReplies;
            int uniqueSenderIps = arpPackets.Select(p => p.SrcIp).Distinct().Count();
            epsilon1 = arpReplies / (double)(arpRequests + 1);
            epsilon2 = uniqueSenderIps / (double)arpPackets.Count;
        }

        return new FlowFeatures
        {
            // Core packet stats (10)
            HeaderLength = first.HeaderLength,
            ProtocolType = protocolType,
            TimeToLive = 0,     // not captured by SharpPcap
            Rate = rate,
            FinFlagNumber = finCount,
            SynFlagNumber = synCount,
            RstFlagNumber = rstCount,
            PshFlagNumber = pshCount,
            AckFlagNumber = ackCount,
            TotSum = totSum,

            // Timing & volume (2)
            Iat = iat,
            Number = sorted.Count,

            // Flow direction stats (18)
            DestinationPort = dstPort,
            ConnectionAttempts = connectionAttempts,
            FwdPacketLengthMax = fwdLengths.Count > 0 ? fwdLengths.Max() : 0,
            FwdPacketLengthMean = fwdLengths.Count > 0 ? fwdLengths.Average() : 0,
            BwdPacketLengthMax = bwdLengths.Count > 0 ? bwdLengths.Max() : 0,
            BwdPacketLengthMean = bwdLengths.Count > 0 ? bwdLengths.Average() : 0,
            MinPacketLength = minPkt,
            MaxPacketLength = maxPkt,
            FwdHeaderLength = fwdHeaderLen,
            BwdHeaderLength = bwdHeaderLen,
            InitWinBytesForward = initWinFwd,
            InitWinBytesBackward = initWinBwd,
            FlowDuration = flowDurationMicro,
            TotalLengthOfFwdPackets = fwdLengths.Sum(),
            TotalLengthOfBwdPackets = bwdLengths.Sum(),
            FwdPacketss = fwdPacketss,
            BwdPacketss = bwdPacketss,
            AveragePacketSize = sorted.Count > 0 ? totSum / sorted.Count : 0,

            // Behavioral discriminators (12)
            DstPortEntropy = dstPortEntropy,
            UniqueDstPorts = uniqueDstPorts,
            SynAckRatio = synAckRatio,
            HandshakeCompleteRatio = handshakeCompleteRatio,
            RstRate = rstRate,
            SmallPktRatio = smallPktRatio,
            PayloadSizeEntropy = payloadSizeEntropy,
            PktBurstCount = pktBurstCount,
            FlowIdleRatio = flowIdleRatio,
            RetransmissionRate = retransmissionRate,
            AvgTtlDeviation = avgTtlDeviation,
            FlagDiversity = flagCombos,

            // ARP-specific (6)
            ArpGratuitousCount = arpGratuitous,
            ArpDuplicateIpCount = arpDupIp,
            ArpReplyNoRequest = arpReplyNoReq,
            ArpMacIpChanges = arpMacIpChanges,
            ArpRequestStorm = arpReqStorm,
            ArpFluxScore = arpFluxScore,

            // Epsilon (2)
            Epsilon1ArpReplyRatio = epsilon1,
            Epsilon2SenderIpDensity = epsilon2,
        };
    }

    // ── Helpers ──────────────────────────────────────────────────────

    /// <summary>Shannon entropy of integer values.</summary>
    private static double ShannonEntropy(IList<int> values)
    {
        if (values.Count == 0) return 0;
        var counts = values.GroupBy(v => v).Select(g => g.Count()).ToList();
        double total = values.Count;
        double entropy = 0;
        foreach (var count in counts)
        {
            if (count > 0)
            {
                double p = count / total;
                entropy -= p * Math.Log2(p);
            }
        }
        return Math.Round(entropy, 4);
    }

    /// <summary>Hashes TCP flag combination to a unique integer for diversity counting.</summary>
    private static int FlagHash(PacketHeaders p)
    {
        int h = 0;
        if (p.FinFlag) h |= 0x01;
        if (p.SynFlag) h |= 0x02;
        if (p.RstFlag) h |= 0x04;
        if (p.PshFlag) h |= 0x08;
        if (p.AckFlag) h |= 0x10;
        return h;
    }
}
