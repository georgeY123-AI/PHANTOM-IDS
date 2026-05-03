using System.Globalization;
using SignatureIDS.Core.DTO.Detection;
using SignatureIDS.Core.ServiceContracts;

namespace SignatureIDS.Infrastructure.Services;

/// <summary>
/// Serializes FlowFeatures into exactly 50 comma-separated values.
/// Column order MUST match dd1_fixed.py v3 FINAL_FEATURES exactly.
/// Uses InvariantCulture to guarantee '.' as decimal separator.
/// </summary>
public class CsvSerializer : ICsvSerializer
{
    private static readonly CultureInfo C = CultureInfo.InvariantCulture;

    public string WriteRow(FlowFeatures f)
    {
        return string.Join(',', new[]
        {
            // [0-9] Core packet stats
            f.HeaderLength.ToString(C),
            f.ProtocolType.ToString(C),
            f.TimeToLive.ToString(C),
            f.Rate.ToString("G6", C),

            f.FinFlagNumber.ToString(C),
            f.SynFlagNumber.ToString(C),
            f.RstFlagNumber.ToString(C),
            f.PshFlagNumber.ToString(C),
            f.AckFlagNumber.ToString(C),

            f.TotSum.ToString("G6", C),

            // [10-11] Timing & volume
            f.Iat.ToString("G6", C),
            f.Number.ToString(C),

            // [12-29] Flow direction stats
            f.DestinationPort.ToString(C),
            f.ConnectionAttempts.ToString(C),

            f.FwdPacketLengthMax.ToString("G6", C),
            f.FwdPacketLengthMean.ToString("G6", C),
            f.BwdPacketLengthMax.ToString("G6", C),
            f.BwdPacketLengthMean.ToString("G6", C),
            f.MinPacketLength.ToString("G6", C),
            f.MaxPacketLength.ToString("G6", C),
            f.FwdHeaderLength.ToString("G6", C),
            f.BwdHeaderLength.ToString("G6", C),
            f.InitWinBytesForward.ToString("G6", C),
            f.InitWinBytesBackward.ToString("G6", C),

            f.FlowDuration.ToString("G6", C),
            f.TotalLengthOfFwdPackets.ToString("G6", C),
            f.TotalLengthOfBwdPackets.ToString("G6", C),
            f.FwdPacketss.ToString("G6", C),
            f.BwdPacketss.ToString("G6", C),
            f.AveragePacketSize.ToString("G6", C),

            // [30-41] Behavioral discriminators (NEW)
            f.DstPortEntropy.ToString("G6", C),
            f.UniqueDstPorts.ToString(C),
            f.SynAckRatio.ToString("G6", C),
            f.HandshakeCompleteRatio.ToString("G6", C),
            f.RstRate.ToString("G6", C),
            f.SmallPktRatio.ToString("G6", C),
            f.PayloadSizeEntropy.ToString("G6", C),
            f.PktBurstCount.ToString(C),
            f.FlowIdleRatio.ToString("G6", C),
            f.RetransmissionRate.ToString("G6", C),
            f.AvgTtlDeviation.ToString("G6", C),
            f.FlagDiversity.ToString(C),

            // [42-47] ARP-specific (NEW)
            f.ArpGratuitousCount.ToString(C),
            f.ArpDuplicateIpCount.ToString(C),
            f.ArpReplyNoRequest.ToString(C),
            f.ArpMacIpChanges.ToString(C),
            f.ArpRequestStorm.ToString(C),
            f.ArpFluxScore.ToString("G6", C),

            // [48-49] Epsilon
            f.Epsilon1ArpReplyRatio.ToString("G6", C),
            f.Epsilon2SenderIpDensity.ToString("G6", C),
        });
    }
}
