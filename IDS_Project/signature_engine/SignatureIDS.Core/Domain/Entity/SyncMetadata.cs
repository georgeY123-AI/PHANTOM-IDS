namespace SignatureIDS.Core.Domain.Entity;

/// <summary>
/// Tracks the last successful rules sync timestamp.
/// Stored as a single document in MongoDB (Id = <c>"rules_sync"</c>).
/// </summary>
public class SyncMetadata
{
    public string Id { get; set; } = "rules_sync";
    /// <summary>UTC timestamp of the last completed sync. Used to enforce the 7-day sync interval.</summary>
    public DateTime LastSyncedAt { get; set; }
}
