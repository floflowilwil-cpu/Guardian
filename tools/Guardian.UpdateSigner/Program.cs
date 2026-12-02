using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Guardian.Updater;

if (args.Length != 3)
{
    Console.Error.WriteLine("Usage: Guardian.UpdateSigner <key-id> <manifest.json> <manifest.sig.json>");
    return 2;
}

var keyId = args[0];
var manifestPath = Path.GetFullPath(args[1]);
var signaturePath = Path.GetFullPath(args[2]);
var privateKeyPem = Environment.GetEnvironmentVariable("GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM");

if (!Regex.IsMatch(keyId, "^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant))
{
    Console.Error.WriteLine("Key ID must contain 1 to 64 letters, digits, dots, underscores, or hyphens.");
    return 2;
}

if (string.IsNullOrWhiteSpace(privateKeyPem))
{
    Console.Error.WriteLine("GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM is not set.");
    return 2;
}

if (!File.Exists(manifestPath))
{
    Console.Error.WriteLine("Manifest file does not exist.");
    return 2;
}

if (string.Equals(manifestPath, signaturePath, StringComparison.OrdinalIgnoreCase) || File.Exists(signaturePath))
{
    Console.Error.WriteLine("Signature output must be a new file, separate from the manifest.");
    return 2;
}

try
{
    var manifestBytes = await File.ReadAllBytesAsync(manifestPath);
    if (manifestBytes.Length == 0 || manifestBytes.Length > new UpdateVerificationOptions().MaxManifestBytes)
    {
        Console.Error.WriteLine("Manifest size is outside the verifier's allowed range.");
        return 2;
    }

    if (!UpdateManifestSerializer.TryDeserialize(manifestBytes, out _, out var parseError))
    {
        Console.Error.WriteLine($"Manifest JSON is invalid: {parseError}");
        return 2;
    }

    using var key = ECDsa.Create();
    key.ImportFromPem(privateKeyPem);
    if (key.KeySize != 256)
    {
        Console.Error.WriteLine("Signing key must be ECDSA P-256.");
        return 2;
    }

    var signature = key.SignData(
        manifestBytes,
        HashAlgorithmName.SHA256,
        DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    var signatureBytes = UpdateManifestSerializer.SerializeSignature(keyId, signature);
    var trustedKey = GuardianUpdateTrustAnchors.CreateDevelopmentKeys()
        .SingleOrDefault(candidate => string.Equals(candidate.KeyId, keyId, StringComparison.Ordinal));
    if (trustedKey is null)
    {
        Console.Error.WriteLine("Key ID is not embedded in this Guardian build as a trusted update key.");
        return 2;
    }

    using var trustedPublicKey = ECDsa.Create();
    trustedPublicKey.ImportSubjectPublicKeyInfo(trustedKey.SubjectPublicKeyInfo.Span, out _);
    if (!trustedPublicKey.VerifyData(
            manifestBytes,
            signature,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
    {
        Console.Error.WriteLine("Signing key does not match the trusted public key embedded in this build.");
        return 2;
    }

    var selfVerification = new UpdateManifestVerifier([trustedKey])
        .Verify(manifestBytes, signatureBytes, UpdatePolicyState.Initial);
    if (!selfVerification.Succeeded)
    {
        Console.Error.WriteLine($"Manifest failed Guardian validation: {selfVerification.Detail}");
        return 2;
    }

    var outputDirectory = Path.GetDirectoryName(signaturePath)
        ?? throw new InvalidOperationException("Signature output directory is invalid.");
    Directory.CreateDirectory(outputDirectory);

    var temporaryPath = Path.Combine(outputDirectory, $".{Guid.NewGuid():N}.signature.tmp");
    try
    {
        await using (var output = new FileStream(
            temporaryPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            options: FileOptions.Asynchronous | FileOptions.WriteThrough))
        {
            await output.WriteAsync(signatureBytes);
            await output.FlushAsync();
        }

        File.Move(temporaryPath, signaturePath);
    }
    finally
    {
        if (File.Exists(temporaryPath))
        {
            File.Delete(temporaryPath);
        }
    }

    Console.WriteLine($"Signature generated for key '{keyId}'.");
    Console.WriteLine($"Manifest: {manifestPath}");
    Console.WriteLine($"Signature envelope: {signaturePath}");
    return 0;
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
{
    Console.Error.WriteLine($"Signing failed ({exception.GetType().Name}).");
    return 1;
}
