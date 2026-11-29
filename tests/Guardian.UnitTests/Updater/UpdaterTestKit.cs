using System.Security.Cryptography;
using Guardian.Contracts.Updates;
using Guardian.Updater;

namespace Guardian.UnitTests.Updater;

/// <summary>
/// Clé de signature éphémère et fabriques de manifestes pour les tests. La clé privée n'existe que le temps du test.
/// </summary>
internal sealed class SigningKit : IDisposable
{
    public const string KeyId = "test-key-1";

    public static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public TrustedUpdateKey Trusted => TrustedUpdateKey.FromPublicKey(KeyId, _key);

    public TrustedUpdateKey TrustedAs(string keyId) => TrustedUpdateKey.FromPublicKey(keyId, _key);

    public byte[] SignatureFile(byte[] manifestBytes, string keyId = KeyId) =>
        UpdateManifestSerializer.SerializeSignature(keyId, _key.SignData(manifestBytes, HashAlgorithmName.SHA256));

    public void Dispose() => _key.Dispose();

    public static UpdateManifestComponent Component(
        string name = "signatures",
        string version = "2.0.0",
        string fileName = "signatures-2.0.0.bin",
        string? sha256 = null,
        long sizeBytes = 1024,
        UpdateComponentKind kind = UpdateComponentKind.SignatureDatabase) =>
        new(kind, name, version, sha256 ?? new string('a', 64), sizeBytes, fileName);

    public static UpdateManifest Manifest(
        IReadOnlyList<UpdateManifestComponent>? components = null,
        long sequence = 5,
        DateTimeOffset? issuedAtUtc = null,
        DateTimeOffset? expiresAtUtc = null)
    {
        var issued = issuedAtUtc ?? Now.AddDays(-1);

        return new UpdateManifest(
            1,
            sequence,
            issued,
            expiresAtUtc ?? issued.AddDays(30),
            components ?? [Component()]);
    }
}

internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
