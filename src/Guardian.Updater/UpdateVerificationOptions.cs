namespace Guardian.Updater;

/// <summary>
/// Bornes de vérification des manifestes et des composants.
/// </summary>
public sealed class UpdateVerificationOptions
{
    /// <summary>Taille maximale d'un manifeste, en octets.</summary>
    public int MaxManifestBytes { get; init; } = 256 * 1024;

    /// <summary>Nombre maximal de composants dans un manifeste.</summary>
    public int MaxComponents { get; init; } = 64;

    /// <summary>Taille maximale d'un composant, en octets.</summary>
    public long MaxComponentBytes { get; init; } = 1L << 31;

    /// <summary>Durée de validité maximale d'un manifeste (fin moins début).</summary>
    public TimeSpan MaxManifestValidity { get; init; } = TimeSpan.FromDays(90);

    /// <summary>Tolérance de décalage d'horloge sur la date de publication.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
