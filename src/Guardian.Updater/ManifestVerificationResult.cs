using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>
/// Résultat de la vérification d'un manifeste signé.
/// </summary>
/// <param name="Succeeded">Indique que le manifeste est authentique, valide et non rejoué.</param>
/// <param name="Manifest">Manifeste vérifié ; <see langword="null"/> en cas de rejet.</param>
/// <param name="RejectionReason">Motif du rejet ; <see cref="UpdateRejectionReason.None"/> en cas de succès.</param>
/// <param name="Detail">Description courte et non sensible du rejet, destinée aux journaux.</param>
public sealed record ManifestVerificationResult(
    bool Succeeded,
    UpdateManifest? Manifest,
    UpdateRejectionReason RejectionReason,
    string? Detail)
{
    /// <summary>
    /// Résultat d'un manifeste accepté.
    /// </summary>
    /// <param name="manifest">Manifeste vérifié.</param>
    /// <returns>Résultat de succès.</returns>
    public static ManifestVerificationResult Accept(UpdateManifest manifest) =>
        new(true, manifest, UpdateRejectionReason.None, null);

    /// <summary>
    /// Résultat d'un manifeste rejeté.
    /// </summary>
    /// <param name="reason">Motif du rejet.</param>
    /// <param name="detail">Description courte et non sensible.</param>
    /// <returns>Résultat d'échec.</returns>
    public static ManifestVerificationResult Reject(UpdateRejectionReason reason, string detail) =>
        new(false, null, reason, detail);
}
