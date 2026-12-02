namespace Guardian.Contracts.Updates;

/// <summary>Composant téléchargé et vérifié, prêt à être confié à un installateur.</summary>
public sealed record UpdateStagedPackageDto(
    UpdateComponentKind Kind,
    string Name,
    string Version,
    string Sha256,
    long SizeBytes,
    string StagedFilePath,
    DateTimeOffset StagedAtUtc);
