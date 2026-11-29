using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>
/// Vérifie l'authenticité et la validité d'un manifeste de mise à jour. Ne fait aucun accès réseau ni disque.
/// </summary>
/// <remarks>
/// <para>Ordre des contrôles, du moins coûteux au plus fin : bornes de taille, enveloppe de signature, clé de confiance,
/// signature ECDSA sur les <b>octets exacts</b> du manifeste, et seulement ensuite lecture du JSON.
/// Un contenu non authentifié n'est donc jamais interprété.</para>
/// <para>Contrôles du manifeste authentique : format strict, champs valides, fenêtre de validité bornée, numéro de séquence non rejoué.
/// Le contrôle de version par composant (anti-downgrade) est fait par <see cref="UpdatePlanner"/>.</para>
/// </remarks>
public sealed partial class UpdateManifestVerifier
{
    private const int MaxSignatureFileBytes = 4096;
    private const int SignatureLengthBytes = 64;
    private const int ExpectedKeySizeBits = 256;

    private readonly Dictionary<string, TrustedUpdateKey> _keys;
    private readonly UpdateVerificationOptions _options;
    private readonly TimeProvider _time;

    /// <summary>
    /// Crée le vérificateur.
    /// </summary>
    /// <param name="trustedKeys">Clés de confiance (au moins une, identifiants uniques, ECDSA P-256).</param>
    /// <param name="options">Bornes de vérification ; valeurs par défaut si omis.</param>
    /// <param name="timeProvider">Horloge ; horloge système si omise.</param>
    /// <exception cref="ArgumentException">Aucune clé, identifiant en double ou clé qui n'est pas ECDSA P-256.</exception>
    public UpdateManifestVerifier(
        IReadOnlyCollection<TrustedUpdateKey> trustedKeys,
        UpdateVerificationOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(trustedKeys);

        if (trustedKeys.Count == 0)
        {
            throw new ArgumentException("At least one trusted update key is required.", nameof(trustedKeys));
        }

        _keys = new Dictionary<string, TrustedUpdateKey>(StringComparer.Ordinal);

        foreach (var key in trustedKeys)
        {
            ArgumentNullException.ThrowIfNull(key);

            if (string.IsNullOrWhiteSpace(key.KeyId) || key.KeyId.Length > 64)
            {
                throw new ArgumentException("A trusted update key has an invalid identifier.", nameof(trustedKeys));
            }

            if (!_keys.TryAdd(key.KeyId, key))
            {
                throw new ArgumentException($"Duplicate trusted update key identifier '{key.KeyId}'.", nameof(trustedKeys));
            }

            EnsureEcdsaP256(key);
        }

        _options = options ?? new UpdateVerificationOptions();
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Vérifie un manifeste et sa signature détachée.
    /// </summary>
    /// <param name="manifestBytes">Octets exacts du fichier manifeste.</param>
    /// <param name="signatureFileBytes">Octets du fichier d'enveloppe de signature.</param>
    /// <param name="state">État mémorisé (dernier numéro de séquence accepté).</param>
    /// <returns>Manifeste vérifié, ou motif précis du rejet.</returns>
    public ManifestVerificationResult Verify(
        ReadOnlySpan<byte> manifestBytes,
        ReadOnlySpan<byte> signatureFileBytes,
        UpdatePolicyState state)
    {
        ArgumentNullException.ThrowIfNull(state);

        if (manifestBytes.IsEmpty || manifestBytes.Length > _options.MaxManifestBytes)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestInvalid, "Manifest size is out of bounds.");
        }

        if (signatureFileBytes.IsEmpty || signatureFileBytes.Length > MaxSignatureFileBytes)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signature file size is out of bounds.");
        }

        if (!UpdateManifestSerializer.TryDeserializeSignature(signatureFileBytes, out var envelope)
            || string.IsNullOrEmpty(envelope.KeyId)
            || !string.Equals(envelope.Algorithm, UpdateManifestSerializer.SignatureAlgorithm, StringComparison.Ordinal))
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signature envelope is malformed or uses an unsupported algorithm.");
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(envelope.Signature ?? string.Empty);
        }
        catch (FormatException)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signature is not valid Base64.");
        }

        if (signature.Length != SignatureLengthBytes)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signature has an unexpected length.");
        }

        if (!_keys.TryGetValue(envelope.KeyId, out var key) || key.IsRevoked)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signing key is unknown or revoked.");
        }

        if (!IsSignatureValid(key, manifestBytes, signature))
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.InvalidSignature, "Signature does not match the manifest.");
        }

        // À partir d'ici, le contenu est authentique : on peut l'interpréter.
        if (!UpdateManifestSerializer.TryDeserialize(manifestBytes, out var manifest, out var parseError))
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestInvalid, parseError);
        }

        var validationError = ValidateStructure(manifest);
        if (validationError is not null)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestInvalid, validationError);
        }

        var now = _time.GetUtcNow();

        if (manifest.IssuedAtUtc - _options.ClockSkew > now)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestInvalid, "Manifest is dated in the future.");
        }

        if (manifest.ExpiresAtUtc <= now)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestExpired, "Manifest has expired.");
        }

        if (manifest.Sequence < state.LastAcceptedSequence)
        {
            return ManifestVerificationResult.Reject(UpdateRejectionReason.ManifestReplayed, "Manifest sequence is older than the last accepted one.");
        }

        return ManifestVerificationResult.Accept(manifest);
    }

    private string? ValidateStructure(UpdateManifest manifest)
    {
        if (manifest.SchemaVersion != 1)
        {
            return "Unsupported manifest schema version.";
        }

        if (manifest.Sequence < 1)
        {
            return "Manifest sequence must be at least 1.";
        }

        if (manifest.ExpiresAtUtc <= manifest.IssuedAtUtc)
        {
            return "Manifest validity window is empty or inverted.";
        }

        if (manifest.ExpiresAtUtc - manifest.IssuedAtUtc > _options.MaxManifestValidity)
        {
            return "Manifest validity window is too long.";
        }

        if (manifest.Components is null || manifest.Components.Count == 0 || manifest.Components.Count > _options.MaxComponents)
        {
            return "Manifest component count is out of bounds.";
        }

        var seen = new HashSet<(UpdateComponentKind, string)>();

        foreach (var component in manifest.Components)
        {
            var error = ValidateComponent(component);
            if (error is not null)
            {
                return error;
            }

            if (!seen.Add((component.Kind, component.Name)))
            {
                return "Manifest lists the same component twice.";
            }
        }

        return null;
    }

    private string? ValidateComponent(UpdateManifestComponent? component)
    {
        if (component is null)
        {
            return "Manifest contains an empty component entry.";
        }

        if (!Enum.IsDefined(component.Kind) || component.Kind == UpdateComponentKind.Unknown)
        {
            return "Component kind is not valid.";
        }

        if (component.Name is null || !SafeNamePattern().IsMatch(component.Name))
        {
            return "Component name is not valid.";
        }

        if (component.FileName is null || !SafeNamePattern().IsMatch(component.FileName) || component.FileName.Contains("..", StringComparison.Ordinal))
        {
            return "Component file name is not valid.";
        }

        if (!ComponentVersion.TryParse(component.Version, out _))
        {
            return "Component version is not valid.";
        }

        if (component.Sha256 is null || !Sha256HexPattern().IsMatch(component.Sha256))
        {
            return "Component SHA-256 is not valid.";
        }

        if (component.SizeBytes < 1 || component.SizeBytes > _options.MaxComponentBytes)
        {
            return "Component size is out of bounds.";
        }

        return null;
    }

    private static bool IsSignatureValid(TrustedUpdateKey key, ReadOnlySpan<byte> manifestBytes, byte[] signature)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(key.SubjectPublicKeyInfo.Span, out _);
            return ecdsa.VerifyData(manifestBytes, signature, HashAlgorithmName.SHA256);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static void EnsureEcdsaP256(TrustedUpdateKey key)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(key.SubjectPublicKeyInfo.Span, out _);

            if (ecdsa.KeySize != ExpectedKeySizeBits)
            {
                throw new ArgumentException($"Trusted update key '{key.KeyId}' is not an ECDSA P-256 key.", nameof(key));
            }
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException($"Trusted update key '{key.KeyId}' is not a valid public key.", nameof(key), ex);
        }
    }

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeNamePattern();

    [GeneratedRegex(@"^[0-9A-Fa-f]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256HexPattern();
}
