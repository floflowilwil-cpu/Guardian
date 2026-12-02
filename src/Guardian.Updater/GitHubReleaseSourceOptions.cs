namespace Guardian.Updater;

/// <summary>
/// Paramètres de la source de mises à jour hébergée dans les releases GitHub.
/// </summary>
/// <remarks>
/// Les téléchargements sont anonymes : aucun jeton n'est jamais embarqué dans l'application.
/// Le dépôt de publication doit donc être lisible publiquement.
/// </remarks>
public sealed class GitHubReleaseSourceOptions
{
    /// <summary>
    /// Serveurs autorisés : <c>github.com</c> et les serveurs de fichiers de releases de GitHub
    /// (GitHub a déjà changé le nom de ce dernier ; les anciens noms restent acceptés).
    /// </summary>
    public static IReadOnlyList<string> DefaultAllowedHosts { get; } =
    [
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
        "github-releases.githubusercontent.com"
    ];

    /// <summary>Propriétaire (compte ou organisation) du dépôt de publication.</summary>
    public required string Owner { get; init; }

    /// <summary>Nom du dépôt de publication.</summary>
    public required string Repository { get; init; }

    /// <summary>Étiquette (tag) de la release à lire ; <see langword="null"/> pour la dernière release publiée.</summary>
    public string? Tag { get; init; }

    /// <summary>Serveurs autorisés, redirections comprises.</summary>
    public IReadOnlyCollection<string> AllowedHosts { get; init; } = DefaultAllowedHosts;

    /// <summary>Nombre maximal de redirections suivies pour un fichier.</summary>
    public int MaxRedirects { get; init; } = 5;

    /// <summary>Délai maximal pour obtenir la réponse (en-têtes) de chaque requête.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
}
