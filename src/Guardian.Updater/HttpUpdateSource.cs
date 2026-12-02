using System.Net;
using System.Text.RegularExpressions;

namespace Guardian.Updater;

/// <summary>
/// Source de mises à jour lisant les fichiers d'une release GitHub publique, en HTTPS et sans authentification.
/// </summary>
/// <remarks>
/// <para><b>Le transport n'est pas de confiance :</b> la sécurité repose sur la signature du manifeste et sur les empreintes
/// des fichiers. Cette source ajoute néanmoins des garde-fous : HTTPS uniquement, serveurs GitHub uniquement (à chaque
/// redirection), pas d'identifiants dans l'adresse, nombre de redirections borné, taille annoncée contrôlée, aucun jeton.</para>
/// <para>Les adresses de redirection contiennent des identifiants temporaires : elles ne sont jamais écrites dans les messages
/// d'erreur (seul le chemin l'est, sans la partie requête).</para>
/// <para>Si une nouvelle release est publiée entre le téléchargement du manifeste et celui d'un composant, le fichier ne
/// correspond plus à l'empreinte du manifeste : l'installation échoue proprement et peut être relancée.</para>
/// </remarks>
public sealed partial class HttpUpdateSource : IUpdateSource
{
   private const string UserAgent = "Guardian-Updater/1.0";

   private const string ManifestFileName = "manifest.json";
   private const string SignatureFileName = "manifest.sig.json";

    private readonly HttpClient _client;
    private readonly GitHubReleaseSourceOptions _options;
    private readonly Uri _baseUri;
    private readonly HashSet<string> _allowedHosts;

    /// <summary>
    /// Crée la source.
    /// </summary>
    /// <param name="client">Client HTTP, de préférence créé par <see cref="CreateHttpClient"/> (redirections manuelles).</param>
    /// <param name="options">Paramètres de la release à lire.</param>
    /// <exception cref="ArgumentException">Propriétaire, dépôt, étiquette ou serveurs invalides.</exception>
    public HttpUpdateSource(HttpClient client, GitHubReleaseSourceOptions options)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (!OwnerPattern().IsMatch(options.Owner ?? string.Empty))
        {
            throw new ArgumentException("Repository owner is not valid.", nameof(options));
        }

        if (!RepositoryPattern().IsMatch(options.Repository ?? string.Empty) || options.Repository is "." or "..")
        {
            throw new ArgumentException("Repository name is not valid.", nameof(options));
        }

        if (options.Tag is not null && (!SegmentPattern().IsMatch(options.Tag) || options.Tag.Contains("..", StringComparison.Ordinal)))
        {
            throw new ArgumentException("Release tag is not valid.", nameof(options));
        }

        if (options.AllowedHosts is null || options.AllowedHosts.Count == 0 || options.MaxRedirects < 0 || options.RequestTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentException("Source options are not valid.", nameof(options));
        }

        _allowedHosts = new HashSet<string>(options.AllowedHosts, StringComparer.OrdinalIgnoreCase);

        _baseUri = options.Tag is null
            ? new Uri($"https://github.com/{options.Owner}/{options.Repository}/releases/latest/download/")
            : new Uri($"https://github.com/{options.Owner}/{options.Repository}/releases/download/{options.Tag}/");
    }

    /// <summary>
    /// Crée un client HTTP adapté : redirections manuelles (donc contrôlées), pas de cookies, pas de décompression automatique.
    /// </summary>
    /// <returns>Client HTTP à libérer par l'appelant (ou à conserver pour la durée du service).</returns>
    public static HttpClient CreateHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };

        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <inheritdoc />
    public Task<Stream> OpenManifestAsync(CancellationToken cancellationToken = default) =>
    GetAsync(ManifestFileName, maxContentLength: null, cancellationToken);

    /// <inheritdoc />
   public Task<Stream> OpenManifestSignatureAsync(CancellationToken cancellationToken = default) =>
    GetAsync(SignatureFileName, maxContentLength: null, cancellationToken);

    /// <inheritdoc />
    public Task<Stream> OpenComponentAsync(UpdateManifestComponent component, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(component);

        if (component.FileName is null || !SegmentPattern().IsMatch(component.FileName) || component.FileName.Contains("..", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Component file name is not allowed.");
        }

        return GetAsync(component.FileName, component.SizeBytes, cancellationToken);
    }

    private async Task<Stream> GetAsync(string fileName, long? maxContentLength, CancellationToken cancellationToken)
    {
        var uri = new Uri(_baseUri, fileName);
        HttpResponseMessage? response = null;

        try
        {
            for (var hop = 0; ; hop++)
            {
                EnsureAllowed(uri);

                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                request.Headers.UserAgent.ParseAdd(UserAgent);

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(_options.RequestTimeout);

                response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);

                if (!IsRedirect(response.StatusCode))
                {
                    break;
                }

                var location = response.Headers.Location;
                response.Dispose();
                response = null;

                if (location is null)
                {
                    throw new InvalidDataException("Redirect without a destination.");
                }

                if (hop >= _options.MaxRedirects)
                {
                    throw new InvalidDataException("Too many redirects.");
                }

                uri = location.IsAbsoluteUri ? location : new Uri(uri, location);
            }

            response.EnsureSuccessStatusCode();

            // Si le client suivait les redirections tout seul, on vérifie au moins la destination finale.
            EnsureAllowed(response.RequestMessage?.RequestUri ?? uri);

            if (maxContentLength is { } max && response.Content.Headers.ContentLength is { } announced && announced > max)
            {
                throw new InvalidDataException("Announced content length is larger than declared.");
            }

            var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            var owned = new ResponseOwningStream(body, response);
            response = null;

            return owned;
        }
        catch
        {
            response?.Dispose();
            throw;
        }
    }

    private void EnsureAllowed(Uri uri)
    {
        if (uri.Scheme != Uri.UriSchemeHttps
            || !uri.IsDefaultPort
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !_allowedHosts.Contains(uri.Host))
        {
            throw new InvalidDataException(
                $"Destination is not allowed: {uri.Scheme}://{uri.Host}{uri.AbsolutePath} (query omitted).");
        }
    }

    private static bool IsRedirect(HttpStatusCode status) =>
        status is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    [GeneratedRegex(@"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$", RegexOptions.CultureInvariant)]
    private static partial Regex OwnerPattern();

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,100}$", RegexOptions.CultureInvariant)]
    private static partial Regex RepositoryPattern();

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex SegmentPattern();

    /// <summary>Flux de réponse qui libère aussi la réponse HTTP à sa fermeture.</summary>
    private sealed class ResponseOwningStream(Stream inner, HttpResponseMessage response) : Stream
    {
        public override bool CanRead => inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
                response.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
