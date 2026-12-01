namespace Guardian.Updater;

/// <summary>Configuration du téléchargement signé; une URI vide désactive le service.</summary>
public sealed class UpdateStagingOptions
{
    public required string ManifestUri { get; init; }
    public required string StagingDirectory { get; init; }
    public required string SequenceStatePath { get; init; }
    public long MaximumPackageBytes { get; init; } = 2L * 1024 * 1024 * 1024;
}
