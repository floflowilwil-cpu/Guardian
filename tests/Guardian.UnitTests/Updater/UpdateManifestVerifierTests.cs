using System.Security.Cryptography;
using System.Text;
using Guardian.Contracts.Updates;
using Guardian.Updater;

namespace Guardian.UnitTests.Updater;

public class UpdateManifestVerifierTests : IDisposable
{
    private readonly SigningKit _kit = new();
    private readonly UpdateManifestVerifier _verifier;

    public UpdateManifestVerifierTests()
    {
        _verifier = new UpdateManifestVerifier([_kit.Trusted], timeProvider: new FixedTimeProvider(SigningKit.Now));
    }

    public void Dispose() => _kit.Dispose();

    private ManifestVerificationResult SignAndVerify(UpdateManifest manifest, UpdatePolicyState? state = null)
    {
        var bytes = UpdateManifestSerializer.Serialize(manifest);
        return _verifier.Verify(bytes, _kit.SignatureFile(bytes), state ?? UpdatePolicyState.Initial);
    }

    [Fact]
    public void Verify_ValidSignedManifest_ShouldBeAccepted()
    {
        var result = SignAndVerify(SigningKit.Manifest());

        Assert.True(result.Succeeded);
        Assert.NotNull(result.Manifest);
        Assert.Equal(UpdateRejectionReason.None, result.RejectionReason);
        Assert.Equal("signatures", result.Manifest.Components[0].Name);
        Assert.Equal(UpdateComponentKind.SignatureDatabase, result.Manifest.Components[0].Kind);
    }

    [Fact]
    public void Verify_TamperedManifest_ShouldBeRejectedAsInvalidSignature()
    {
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());
        var signature = _kit.SignatureFile(bytes);
        bytes[^1] ^= 0x01;

        var result = _verifier.Verify(bytes, signature, UpdatePolicyState.Initial);

        Assert.False(result.Succeeded);
        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_SignedByAnotherKeyWithSameId_ShouldBeRejected()
    {
        using var attacker = new SigningKit();
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());

        var result = _verifier.Verify(bytes, attacker.SignatureFile(bytes), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_UnknownKeyId_ShouldBeRejected()
    {
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());

        var result = _verifier.Verify(bytes, _kit.SignatureFile(bytes, keyId: "inconnue"), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_RevokedKey_ShouldBeRejectedEvenWithValidSignature()
    {
        var revoked = _kit.Trusted with { IsRevoked = true };
        var verifier = new UpdateManifestVerifier([revoked], timeProvider: new FixedTimeProvider(SigningKit.Now));
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());

        var result = verifier.Verify(bytes, _kit.SignatureFile(bytes), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_KeyRotation_ShouldAcceptManifestsSignedByEitherTrustedKey()
    {
        using var nextKit = new SigningKit();
        var verifier = new UpdateManifestVerifier(
            [_kit.Trusted, nextKit.TrustedAs("test-key-2")],
            timeProvider: new FixedTimeProvider(SigningKit.Now));
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());

        var signedByCurrent = verifier.Verify(bytes, _kit.SignatureFile(bytes), UpdatePolicyState.Initial);
        var signedByNext = verifier.Verify(bytes, nextKit.SignatureFile(bytes, "test-key-2"), UpdatePolicyState.Initial);

        Assert.True(signedByCurrent.Succeeded);
        Assert.True(signedByNext.Succeeded);
    }

    [Theory]
    [InlineData("{\"keyId\":\"test-key-1\",\"algorithm\":\"RS256\",\"signature\":\"AAAA\"}")]
    [InlineData("{\"keyId\":\"test-key-1\",\"algorithm\":\"ES256\",\"signature\":\"pas-du-base64!\"}")]
    [InlineData("{\"keyId\":\"\",\"algorithm\":\"ES256\",\"signature\":\"AAAA\"}")]
    [InlineData("{\"keyId\":\"test-key-1\",\"algorithm\":\"ES256\",\"signature\":\"AAAA\",\"extra\":1}")]
    [InlineData("pas du json")]
    public void Verify_MalformedSignatureFile_ShouldBeRejected(string signatureFile)
    {
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());

        var result = _verifier.Verify(bytes, Encoding.UTF8.GetBytes(signatureFile), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_SignatureOfWrongLength_ShouldBeRejected()
    {
        var bytes = UpdateManifestSerializer.Serialize(SigningKit.Manifest());
        var shortSignature = UpdateManifestSerializer.SerializeSignature(SigningKit.KeyId, new byte[10]);

        var result = _verifier.Verify(bytes, shortSignature, UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.InvalidSignature, result.RejectionReason);
    }

    [Fact]
    public void Verify_OversizedManifest_ShouldBeRejectedBeforeAnyParsing()
    {
        var result = _verifier.Verify(new byte[300_000], [1, 2, 3], UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, result.RejectionReason);
    }

    [Fact]
    public void Verify_ExpiredManifest_ShouldBeRejected()
    {
        var manifest = SigningKit.Manifest(
            issuedAtUtc: SigningKit.Now.AddDays(-10),
            expiresAtUtc: SigningKit.Now.AddDays(-1));

        Assert.Equal(UpdateRejectionReason.ManifestExpired, SignAndVerify(manifest).RejectionReason);
    }

    [Fact]
    public void Verify_ManifestDatedInTheFuture_ShouldBeRejected()
    {
        var manifest = SigningKit.Manifest(issuedAtUtc: SigningKit.Now.AddHours(1));

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, SignAndVerify(manifest).RejectionReason);
    }

    [Fact]
    public void Verify_ManifestWithExcessiveValidity_ShouldBeRejected()
    {
        var issued = SigningKit.Now.AddDays(-1);
        var manifest = SigningKit.Manifest(issuedAtUtc: issued, expiresAtUtc: issued.AddDays(91));

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, SignAndVerify(manifest).RejectionReason);
    }

    [Theory]
    [InlineData(9, false)]
    [InlineData(10, true)]
    [InlineData(11, true)]
    public void Verify_ShouldRejectReplayedSequenceOnly(long sequence, bool accepted)
    {
        var result = SignAndVerify(SigningKit.Manifest(sequence: sequence), new UpdatePolicyState(10));

        Assert.Equal(accepted, result.Succeeded);

        if (!accepted)
        {
            Assert.Equal(UpdateRejectionReason.ManifestReplayed, result.RejectionReason);
        }
    }

    [Theory]
    [InlineData("slash")]
    [InlineData("backslash")]
    [InlineData("dots")]
    [InlineData("name-space")]
    [InlineData("short-sha")]
    [InlineData("bad-version")]
    [InlineData("one-part-version")]
    [InlineData("zero-size")]
    [InlineData("huge-size")]
    [InlineData("unknown-kind")]
    public void Verify_SignedButInvalidComponent_ShouldBeRejectedAsInvalidManifest(string flaw)
    {
        var component = flaw switch
        {
            "slash" => SigningKit.Component(fileName: "sous/dossier.bin"),
            "backslash" => SigningKit.Component(fileName: "..\\evil.dll"),
            "dots" => SigningKit.Component(fileName: "x..bin"),
            "name-space" => SigningKit.Component(name: "mon composant"),
            "short-sha" => SigningKit.Component(sha256: "abc123"),
            "bad-version" => SigningKit.Component(version: "1.0-beta"),
            "one-part-version" => SigningKit.Component(version: "1"),
            "zero-size" => SigningKit.Component(sizeBytes: 0),
            "huge-size" => SigningKit.Component(sizeBytes: 1L << 40),
            "unknown-kind" => SigningKit.Component(kind: UpdateComponentKind.Unknown),
            _ => throw new ArgumentOutOfRangeException(nameof(flaw))
        };

        var result = SignAndVerify(SigningKit.Manifest([component]));

        Assert.False(result.Succeeded);
        Assert.Equal(UpdateRejectionReason.ManifestInvalid, result.RejectionReason);
    }

    [Fact]
    public void Verify_EmptyOrDuplicateComponents_ShouldBeRejected()
    {
        Assert.Equal(
            UpdateRejectionReason.ManifestInvalid,
            SignAndVerify(SigningKit.Manifest([])).RejectionReason);

        Assert.Equal(
            UpdateRejectionReason.ManifestInvalid,
            SignAndVerify(SigningKit.Manifest([SigningKit.Component(), SigningKit.Component(version: "2.1.0")])).RejectionReason);
    }

    [Fact]
    public void Verify_SignedManifestWithUnknownProperty_ShouldBeRejected()
    {
        var json = Encoding.UTF8.GetString(UpdateManifestSerializer.Serialize(SigningKit.Manifest())).Insert(1, "\"extra\":1,");
        var bytes = Encoding.UTF8.GetBytes(json);

        var result = _verifier.Verify(bytes, _kit.SignatureFile(bytes), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, result.RejectionReason);
    }

    [Fact]
    public void Verify_SignedManifestUsingNumericEnum_ShouldBeRejected()
    {
        var json = Encoding.UTF8.GetString(UpdateManifestSerializer.Serialize(SigningKit.Manifest()))
            .Replace("\"kind\": \"SignatureDatabase\"", "\"kind\": 2", StringComparison.Ordinal);
        var bytes = Encoding.UTF8.GetBytes(json);

        var result = _verifier.Verify(bytes, _kit.SignatureFile(bytes), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, result.RejectionReason);
    }

    [Fact]
    public void Verify_SignedButNotJson_ShouldBeRejectedAsInvalidManifest()
    {
        var bytes = Encoding.UTF8.GetBytes("ceci n'est pas du json");

        var result = _verifier.Verify(bytes, _kit.SignatureFile(bytes), UpdatePolicyState.Initial);

        Assert.Equal(UpdateRejectionReason.ManifestInvalid, result.RejectionReason);
    }

    [Fact]
    public void Constructor_ShouldRefuseUnusableKeySets()
    {
        Assert.Throws<ArgumentException>(() => new UpdateManifestVerifier([]));
        Assert.Throws<ArgumentException>(() => new UpdateManifestVerifier([_kit.Trusted, _kit.Trusted]));
        Assert.Throws<ArgumentException>(() => new UpdateManifestVerifier([new TrustedUpdateKey("garbage", new byte[] { 1, 2, 3 })]));

        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<ArgumentException>(() => new UpdateManifestVerifier([TrustedUpdateKey.FromPublicKey("p384", p384)]));
    }

    [Fact]
    public void Serializer_ShouldRoundTripAManifest()
    {
        var original = SigningKit.Manifest([SigningKit.Component(), SigningKit.Component(name: "modele", kind: UpdateComponentKind.AiModel, fileName: "modele.bin")]);

        var ok = UpdateManifestSerializer.TryDeserialize(UpdateManifestSerializer.Serialize(original), out var loaded, out _);

        Assert.True(ok);
        Assert.NotNull(loaded);
        Assert.Equal(original.Sequence, loaded.Sequence);
        Assert.Equal(original.IssuedAtUtc, loaded.IssuedAtUtc);
        Assert.Equal(2, loaded.Components.Count);
        Assert.Equal(UpdateComponentKind.AiModel, loaded.Components[1].Kind);
    }
}
