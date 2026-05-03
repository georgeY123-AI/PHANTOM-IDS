namespace SignatureIDS.Core.DTO.Detection;

public class MlResult
{
    public bool IsAttack { get; set; }
    public string? AttackType { get; set; }     // "DOS", "RECON", "BRUTE", "ARP" — null if NORMAL
    public string? AttackSubtype { get; set; }  // For DOS: "SYN_FLOOD", "ACK_FLOOD", "FRAG", "ENTROPY_DROP", "BURST", "SYN_IMBALANCE" — null otherwise
    public double Confidence { get; set; }
    public int FlowCount { get; set; }
    public Alert? Alert { get; set; }
}
