using SignatureIDS.Core.Domain.Entity;

namespace SignatureIDS.Core.DTO.Detection;

/// <summary>
/// The outcome of a signature detection check against a single packet.
/// </summary>
public class DetectionResult
{
    /// <summary><c>true</c> if at least one rule matched the packet.</summary>
    public bool IsMatch { get; set; }
    /// <summary>The first rule that matched, or <c>null</c> if no match was found.</summary>
    public Rule? MatchedRule { get; set; }
}
