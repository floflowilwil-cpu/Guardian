using Guardian.Desktop.Models;

namespace Guardian.Desktop.Services;

/// <summary>
/// Accès de l'interface au service Guardian. L'UI n'effectue aucune opération privilégiée :
/// elle émet des demandes, le service applique ses contrôles d'accès et les contrats de Guardian.Contracts.
/// </summary>
public interface IGuardianClient
{
    /// <summary>Vrai si une partie des données affichées est fictive (modules pas encore branchés).</summary>
    bool IsDemo { get; }

    Task<GuardianSnapshot> GetSnapshotAsync(CancellationToken ct = default);

    Task<bool> StartScanAsync(ScanKind kind, string? customPath, IProgress<ScanProgress> progress, CancellationToken ct = default);

    Task<bool> QuarantineThreatAsync(Guid threatId, CancellationToken ct = default);

    Task<bool> RestoreAsync(IEnumerable<Guid> ids, CancellationToken ct = default);

    Task<bool> DeleteAsync(IEnumerable<Guid> ids, CancellationToken ct = default);

    Task<string?> AskAssistantAsync(string prompt, CancellationToken ct = default);

    Task<Guardian.Contracts.AI.Models.EmberDetectionResult?> AnalyzeEmberFileAsync(string filePath, CancellationToken ct = default) =>
        Task.FromResult<Guardian.Contracts.AI.Models.EmberDetectionResult?>(null);

    Task<Guardian.Contracts.AI.Models.ThreatGraph?> CorrelateRecentSignalsAsync(CancellationToken ct = default) =>
        Task.FromResult<Guardian.Contracts.AI.Models.ThreatGraph?>(null);

    Task<Guardian.Contracts.Updates.UpdateCheckResultDto?> CheckForUpdatesAsync(CancellationToken ct = default) =>
        Task.FromResult<Guardian.Contracts.Updates.UpdateCheckResultDto?>(null);

    Task<Guardian.Contracts.Updates.UpdateStagedPackageDto?> DownloadUpdateAsync(
        Guardian.Contracts.Updates.UpdateComponentInfoDto component,
        CancellationToken ct = default) =>
        Task.FromResult<Guardian.Contracts.Updates.UpdateStagedPackageDto?>(null);

    /// <summary>Motif de l'échec de la dernière action de quarantaine (restauration refusée, fichier introuvable…).</summary>
    string? LastError => null;

    /// <summary>Événements récents du service (journal d'audit), du plus récent au plus ancien ; vide si indisponible.</summary>
    Task<IReadOnlyList<ActivityEvent>> GetRecentActivityAsync(int maxCount, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ActivityEvent>>(Array.Empty<ActivityEvent>());
}
