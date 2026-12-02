using System.Security.Cryptography;
using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>
/// Vérifie qu'un fichier téléchargé correspond exactement à son entrée de manifeste (taille puis SHA-256).
/// </summary>
public static class UpdateComponentFileVerifier
{
    /// <summary>
    /// Contrôle la taille puis l'empreinte du fichier, avec une comparaison à temps constant.
    /// </summary>
    /// <param name="component">Entrée du manifeste vérifié.</param>
    /// <param name="filePath">Chemin du fichier téléchargé.</param>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    /// <returns><see cref="UpdateRejectionReason.None"/> si le fichier est conforme ; <see cref="UpdateRejectionReason.HashMismatch"/> sinon.</returns>
    public static async Task<UpdateRejectionReason> VerifyAsync(
        UpdateManifestComponent component,
        string filePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(component);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        var info = new FileInfo(filePath);

        if (!info.Exists || info.Length != component.SizeBytes)
        {
            return UpdateRejectionReason.HashMismatch;
        }

        byte[] expected;
        try
        {
            expected = Convert.FromHexString(component.Sha256);
        }
        catch (FormatException)
        {
            return UpdateRejectionReason.ManifestInvalid;
        }

        await using var stream = new FileStream(
            filePath,
            new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.Read,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan
            });

        var actual = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);

        return CryptographicOperations.FixedTimeEquals(actual, expected)
            ? UpdateRejectionReason.None
            : UpdateRejectionReason.HashMismatch;
    }
}
