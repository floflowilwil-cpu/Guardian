namespace Guardian.Contracts.Scanning;

/// <summary>Dossier exclu des analyses.</summary>
public sealed record ScanExclusion(string FolderPath, DateTime AddedAtUtc);

/// <summary>
/// Source des exclusions d'analyse. La source de vérité doit être protégée (service, base de données)
/// et chaque modification doit être journalisée : une exclusion est un trou volontaire dans la détection.
/// </summary>
public interface IScanExclusionProvider
{
    IReadOnlyList<ScanExclusion> GetExclusions();
}
