using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Guardian.Updater;

/// <summary>
/// Sérialisation stricte du manifeste et de sa signature : propriétés inconnues refusées, énumérations en texte uniquement.
/// </summary>
public static class UpdateManifestSerializer
{
    /// <summary>Seul algorithme de signature accepté : ECDSA P-256 avec SHA-256.</summary>
    public const string SignatureAlgorithm = "ES256";

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false) }
    };

    /// <summary>
    /// Sérialise un manifeste en JSON UTF-8. Ce sont ces octets exacts qui doivent être signés.
    /// </summary>
    /// <param name="manifest">Manifeste à sérialiser.</param>
    /// <returns>Octets UTF-8 du manifeste.</returns>
    public static byte[] Serialize(UpdateManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return JsonSerializer.SerializeToUtf8Bytes(manifest, Options);
    }

    /// <summary>
    /// Sérialise une enveloppe de signature détachée.
    /// </summary>
    /// <param name="keyId">Identifiant de la clé de signature.</param>
    /// <param name="signature">Signature brute (64 octets).</param>
    /// <returns>Octets UTF-8 de l'enveloppe.</returns>
    public static byte[] SerializeSignature(string keyId, ReadOnlySpan<byte> signature)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

        var envelope = new UpdateSignatureEnvelope(keyId, SignatureAlgorithm, Convert.ToBase64String(signature));
        return JsonSerializer.SerializeToUtf8Bytes(envelope, Options);
    }

    /// <summary>
    /// Lit un manifeste. À n'appeler qu'après vérification de la signature.
    /// </summary>
    /// <param name="utf8Json">Octets UTF-8 du manifeste.</param>
    /// <param name="manifest">Manifeste lu, si la lecture réussit.</param>
    /// <param name="error">Description non sensible de l'échec.</param>
    /// <returns><see langword="true"/> si le JSON correspond strictement au format attendu.</returns>
    public static bool TryDeserialize(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out UpdateManifest? manifest,
        [NotNullWhen(false)] out string? error)
    {
        try
        {
            manifest = JsonSerializer.Deserialize<UpdateManifest>(utf8Json, Options);
            error = manifest is null ? "Manifest is empty." : null;
            return manifest is not null;
        }
        catch (JsonException)
        {
            manifest = null;
            error = "Manifest JSON does not match the expected format.";
            return false;
        }
    }

    /// <summary>
    /// Lit une enveloppe de signature détachée.
    /// </summary>
    /// <param name="utf8Json">Octets UTF-8 de l'enveloppe.</param>
    /// <param name="envelope">Enveloppe lue, si la lecture réussit.</param>
    /// <returns><see langword="true"/> si le JSON correspond strictement au format attendu.</returns>
    public static bool TryDeserializeSignature(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out UpdateSignatureEnvelope? envelope)
    {
        try
        {
            envelope = JsonSerializer.Deserialize<UpdateSignatureEnvelope>(utf8Json, Options);
            return envelope is not null;
        }
        catch (JsonException)
        {
            envelope = null;
            return false;
        }
    }
}
