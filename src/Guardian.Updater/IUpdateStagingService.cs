using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>Contrôle et télécharge des mises à jour signées en zone de staging, sans les installer.</summary>
public interface IUpdateStagingService
{
    Task<UpdateCheckResultDto> CheckForUpdatesAsync(CancellationToken cancellationToken = default);

    Task<UpdateStagedPackageDto> DownloadAsync(
        UpdateComponentKind kind,
        string name,
        string version,
        CancellationToken cancellationToken = default);
}
