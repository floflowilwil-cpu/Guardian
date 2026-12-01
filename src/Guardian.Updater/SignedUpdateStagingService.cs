using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Guardian.Contracts.Common;
using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>Récupère des manifestes signés et place les composants vérifiés dans un répertoire de staging.</summary>
public sealed class SignedUpdateStagingService : IUpdateStagingService
{
    private const int MaximumSignatureBytes = 4096;
    private static readonly JsonSerializerOptions StateJson = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _httpClient;
    private readonly UpdateManifestVerifier _verifier;
    private readonly UpdateStagingOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _stateGate = new(1, 1);

    public SignedUpdateStagingService(
        HttpClient httpClient,
        UpdateManifestVerifier verifier,
        UpdateStagingOptions options,
        TimeProvider? timeProvider = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? TimeProvider.System;
        ValidateOptions(options);
    }

    public async Task<UpdateCheckResultDto> CheckForUpdatesAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var manifest = await GetVerifiedManifestAsync(cancellationToken).ConfigureAwait(false);
            return new UpdateCheckResultDto(
                _timeProvider.GetUtcNow(),
                true,
                manifest.Components.Select(component => new UpdateComponentInfoDto(
                    component.Kind, component.Name, null, component.Version)).ToArray(),
                null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException or InvalidDataException or CryptographicException or ArgumentException)
        {
            return new UpdateCheckResultDto(
                _timeProvider.GetUtcNow(),
                false,
                [],
                new DiagnosticErrorDto("update_check_failed", exception.Message, _timeProvider.GetUtcNow()));
        }
    }

    public async Task<UpdateStagedPackageDto> DownloadAsync(
        UpdateComponentKind kind,
        string name,
        string version,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        var manifest = await GetVerifiedManifestAsync(cancellationToken).ConfigureAwait(false);
        var component = manifest.Components.SingleOrDefault(candidate =>
            candidate.Kind == kind &&
            string.Equals(candidate.Name, name, StringComparison.Ordinal) &&
            string.Equals(candidate.Version, version, StringComparison.Ordinal));
        if (component is null)
        {
            throw new InvalidDataException("The selected component and version are not present in the verified manifest.");
        }

        Directory.CreateDirectory(_options.StagingDirectory);
        var fileName = $"{(int)component.Kind}-{component.Name}-{component.Version}-{component.Sha256[..12]}-{component.FileName}";
        var finalPath = Path.Combine(_options.StagingDirectory, fileName);
        if (File.Exists(finalPath))
        {
            var existingResult = await UpdateComponentFileVerifier.VerifyAsync(component, finalPath, cancellationToken).ConfigureAwait(false);
            if (existingResult == UpdateRejectionReason.None)
            {
                return ToDto(component, finalPath);
            }

            throw new IOException("An invalid staged file already exists at the signed target path.");
        }

        var packageUri = new Uri(new Uri(_options.ManifestUri), component.FileName);
        if (packageUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidDataException("Update packages must be downloaded over HTTPS.");
        }

        var temporaryPath = Path.Combine(_options.StagingDirectory, $".{Guid.NewGuid():N}.partial");
        try
        {
            using var response = await _httpClient.GetAsync(
                packageUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            EnsureFinalResponseUsesHttps(response);
            if (response.Content.Headers.ContentLength is long contentLength && contentLength != component.SizeBytes)
            {
                throw new InvalidDataException("Downloaded package size does not match the signed manifest.");
            }

            await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var target = new FileStream(
                temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 128 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan | FileOptions.WriteThrough);
            var buffer = new byte[128 * 1024];
            long total = 0;
            while (true)
            {
                var read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > component.SizeBytes || total > _options.MaximumPackageBytes)
                {
                    throw new InvalidDataException("Downloaded package exceeds the signed or configured size limit.");
                }

                await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            await target.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (total != component.SizeBytes)
            {
                throw new InvalidDataException("Downloaded package size does not match the signed manifest.");
            }

            var verification = await UpdateComponentFileVerifier.VerifyAsync(component, temporaryPath, cancellationToken).ConfigureAwait(false);
            if (verification != UpdateRejectionReason.None)
            {
                throw new CryptographicException("Downloaded package hash does not match the signed manifest.");
            }

            File.Move(temporaryPath, finalPath);
            return ToDto(component, finalPath);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private async Task<UpdateManifest> GetVerifiedManifestAsync(CancellationToken cancellationToken)
    {
        var manifestUri = new Uri(_options.ManifestUri);
        var signatureUri = new Uri(manifestUri, "manifest.sig.json");
        var manifestBytes = await GetBoundedBytesAsync(manifestUri, new UpdateVerificationOptions().MaxManifestBytes, cancellationToken).ConfigureAwait(false);
        var signatureBytes = await GetBoundedBytesAsync(signatureUri, MaximumSignatureBytes, cancellationToken).ConfigureAwait(false);

        await _stateGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await ReadStateAsync(cancellationToken).ConfigureAwait(false);
            var verification = _verifier.Verify(manifestBytes, signatureBytes, state);
            if (!verification.Succeeded || verification.Manifest is null)
            {
                throw new InvalidDataException(verification.Detail ?? "Update manifest verification failed.");
            }

            if (verification.Manifest.Sequence > state.LastAcceptedSequence)
            {
                await WriteStateAsync(new UpdatePolicyState(verification.Manifest.Sequence), cancellationToken).ConfigureAwait(false);
            }

            return verification.Manifest;
        }
        finally
        {
            _stateGate.Release();
        }
    }

    private async Task<byte[]> GetBoundedBytesAsync(Uri uri, int maximumBytes, CancellationToken cancellationToken)
    {
        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidDataException("Update metadata and packages must use HTTPS.");
        }

        using var response = await _httpClient.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        EnsureFinalResponseUsesHttps(response);
        if (response.Content.Headers.ContentLength is long length && length > maximumBytes)
        {
            throw new InvalidDataException("Update metadata exceeds its maximum allowed size.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var output = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (output.Length + read > maximumBytes)
            {
                throw new InvalidDataException("Update metadata exceeds its maximum allowed size.");
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    private async Task<UpdatePolicyState> ReadStateAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_options.SequenceStatePath))
        {
            return UpdatePolicyState.Initial;
        }

        await using var input = File.OpenRead(_options.SequenceStatePath);
        return await JsonSerializer.DeserializeAsync<UpdatePolicyState>(input, StateJson, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidDataException("Update anti-replay state is empty or invalid.");
    }

    private async Task WriteStateAsync(UpdatePolicyState state, CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_options.SequenceStatePath)
            ?? throw new InvalidOperationException("Update state path has no parent directory.");
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(directory, $".{Guid.NewGuid():N}.state.tmp");
        try
        {
            await using (var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(output, state, StateJson, cancellationToken).ConfigureAwait(false);
                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(temporaryPath, _options.SequenceStatePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private UpdateStagedPackageDto ToDto(UpdateManifestComponent component, string path) => new(
        component.Kind, component.Name, component.Version, component.Sha256, component.SizeBytes, path, _timeProvider.GetUtcNow());

    private static void EnsureFinalResponseUsesHttps(HttpResponseMessage response)
    {
        if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidDataException("An update server redirected a request away from HTTPS.");
        }
    }

    private static void ValidateOptions(UpdateStagingOptions options)
    {
        if (!Uri.TryCreate(options.ManifestUri, UriKind.Absolute, out var manifestUri) ||
            manifestUri.Scheme != Uri.UriSchemeHttps ||
            !manifestUri.AbsolutePath.EndsWith("manifest.json", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(options.StagingDirectory) ||
            string.IsNullOrWhiteSpace(options.SequenceStatePath) ||
            options.MaximumPackageBytes <= 0)
        {
            throw new ArgumentException("Signed update staging options are incomplete or invalid.", nameof(options));
        }
    }
}
