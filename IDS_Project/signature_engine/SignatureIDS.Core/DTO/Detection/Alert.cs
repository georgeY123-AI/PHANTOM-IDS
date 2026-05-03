namespace SignatureIDS.Core.DTO.Detection;

public class Alert
{
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public int? Sid { get; set; }               // null for ML-generated alerts
    public string Msg { get; set; } = "";
    public string? SrcIp { get; set; }
    public string? DstIp { get; set; }
    public int? SrcPort { get; set; }
    public int? DstPort { get; set; }
    public string? Protocol { get; set; }
    public string DetectionSource { get; set; } = "";  // "Signature" or "ML"
    public string? ClassDescription { get; set; }
    public int? Priority { get; set; }          // 1=Critical, 2=High, 3=Medium, 4=Low
    public string? AttackSubtype { get; set; }  // For DOS: "SYN_FLOOD", "BURST", etc. null for non-DoS
}
