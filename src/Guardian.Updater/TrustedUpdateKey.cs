using System.Security.Cryptography;

namespace Guardian.Updater;

/// <summary>
/// Clé publique de confiance pour vérifier les manifestes (ECDSA P-256).
/// </summary>
/// <remarks>
/// La rotation se fait en publiant plusieurs clés de confiance à la fois ; une clé compromise est marquée révoquée.
/// Aucune clé privée ne doit jamais figurer dans le dépôt ni dans l'application.
/// </remarks>
/// <param name="KeyId">Identifiant de la clé, cité dans l'enveloppe de signature.</param>
/// <param name="SubjectPublicKeyInfo">Clé publique au format SubjectPublicKeyInfo (DER).</param>
/// <param name="IsRevoked">Indique que la clé est révoquée et ne doit plus valider aucun manifeste.</param>
public sealed record TrustedUpdateKey(
    string KeyId,
    ReadOnlyMemory<byte> SubjectPublicKeyInfo,
    bool IsRevoked = false)
{
    /// <summary>
    /// Crée une clé de confiance à partir d'une clé ECDSA (seule la partie publique est exportée).
    /// </summary>
    /// <param name="keyId">Identifiant de la clé.</param>
    /// <param name="key">Clé ECDSA.</param>
    /// <returns>Clé de confiance contenant uniquement la partie publique.</returns>
    public static TrustedUpdateKey FromPublicKey(string keyId, ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new TrustedUpdateKey(keyId, key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>
    /// Crée une clé de confiance à partir d'un PEM ECDSA public.
    /// </summary>
    /// <param name="keyId">Identifiant stable de la clé.</param>
    /// <param name="publicKeyPem">Clé publique PEM, jamais une clé privée.</param>
    /// <returns>Clé publique encodée en SubjectPublicKeyInfo.</returns>
    public static TrustedUpdateKey FromPublicKeyPem(string keyId, string publicKeyPem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPem);

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(publicKeyPem);
        if (ecdsa.KeySize != 256)
        {
            throw new ArgumentException("Trusted update keys must use ECDSA P-256.", nameof(publicKeyPem));
        }

        return FromPublicKey(keyId, ecdsa);
    }
}
