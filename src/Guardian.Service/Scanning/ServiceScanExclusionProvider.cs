using Guardian.Contracts.Scanning;

namespace Guardian.Service.Scanning;

/// <summary>
/// Fournisseur thread-safe d'exclusions de scan administrées par le service pour l'analyse en cours.
/// </summary>
public sealed class ServiceScanExclusionProvider : IScanExclusionProvider
{
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private IReadOnlyList<ScanExclusion> _exclusions = [];

    /// <summary>
    /// Initialise le fournisseur d'exclusions côté service.
    /// </summary>
    /// <param name="timeProvider">Horloge injectée optionnelle.</param>
    public ServiceScanExclusionProvider(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Met à jour de façon atomique la liste des dossiers exclus pour les analyses lancées via IPC.
    /// La validation de sûreté (refus racine disque et dossier Windows) reste appliquée par <see cref="Guardian.Scanner.ScanExclusionMatcher"/>.
    /// </summary>
    /// <param name="excludedFolders">Chemins transmis dans la requête IPC.</param>
    public void SetExclusions(IEnumerable<string>? excludedFolders)
    {
        var now = _timeProvider.GetUtcNow().UtcDateTime;
        var updated = excludedFolders is null
            ? []
            : excludedFolders
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Select(p => new ScanExclusion(p.Trim(), now))
                .ToArray();

        lock (_gate)
        {
            _exclusions = updated;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<ScanExclusion> GetExclusions()
    {
        lock (_gate)
        {
            return _exclusions;
        }
    }
}
