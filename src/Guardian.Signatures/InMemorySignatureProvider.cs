using Guardian.Contracts.Signatures;

namespace Guardian.Signatures;

/// <summary>
/// Fournisseur de signatures en mémoire, éventuellement chargé depuis un fichier
/// (voir <see cref="SignatureDatabaseFile"/>).
/// </summary>
public sealed class InMemorySignatureProvider : ISignatureProvider, ISignatureDatabaseInfoProvider
{
    private readonly Dictionary<string, SignatureMatch> _bySha256 =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly SignatureDatabaseInfo? _info;

    public InMemorySignatureProvider(
        IEnumerable<SignatureMatch> signatures,
        SignatureDatabaseInfo? info = null)
    {
        ArgumentNullException.ThrowIfNull(signatures);

        foreach (SignatureMatch signature in signatures)
        {
            if (!Sha256Format.IsValid(signature.Sha256))
            {
                throw new ArgumentException(
                    $"SHA-256 invalide pour la signature '{signature.SignatureId}'.",
                    nameof(signatures));
            }

            _bySha256[signature.Sha256] = signature;
        }

        _info = info;
    }

    public int Count => _bySha256.Count;

    public static InMemorySignatureProvider FromDatabase(SignatureDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        return new InMemorySignatureProvider(database.Signatures, database.Info);
    }

    public SignatureDatabaseInfo? GetDatabaseInfo() => _info;

    public Task<SignatureMatch?> FindBySha256Async(
        string sha256,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sha256);
        cancellationToken.ThrowIfCancellationRequested();

        string key = sha256.Trim();
        SignatureMatch? match = null;

        if (_bySha256.ContainsKey(key))
        {
            match = _bySha256[key];
        }

        return Task.FromResult(match);
    }
}
