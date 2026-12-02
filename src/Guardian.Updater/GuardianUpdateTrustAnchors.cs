namespace Guardian.Updater;

/// <summary>
/// Clés publiques de confiance intégrées à Guardian pour vérifier les manifestes de mise à jour.
/// </summary>
public static class GuardianUpdateTrustAnchors
{
    /// <summary>
    /// Identifiant réservé à la clé de développement créée pendant l'intégration initiale.
    /// Remplacer cette clé par la clé de publication contrôlée par l'équipe avant toute diffusion.
    /// </summary>
    public const string DevelopmentKeyId = "guardian-update-dev-2026-12";

    private const string DevelopmentPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEagEvOj2MpRVyfv4J6ccFE5VdDuoe
        g6IUXS0I52i1ZFOvhmpjttt6/MAU6VIBphUYJu8DhN3Ah24kPvAx7rwXsQ==
        -----END PUBLIC KEY-----
        """;

    /// <summary>Construit le jeu de clés de confiance de développement.</summary>
    public static IReadOnlyCollection<TrustedUpdateKey> CreateDevelopmentKeys() =>
    [
        TrustedUpdateKey.FromPublicKeyPem(DevelopmentKeyId, DevelopmentPublicKeyPem)
    ];
}
