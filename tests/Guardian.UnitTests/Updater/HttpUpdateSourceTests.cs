
using System.Net;
using Guardian.Contracts.Updates;
using Guardian.Updater;

namespace Guardian.UnitTests.Updater;

public class HttpUpdateSourceTests
{
    private const string LatestManifestUrl =
        "https://github.com/acme/guardian-releases/releases/latest/download/manifest.json";

    private static GitHubReleaseSourceOptions Options(
        string? tag = null,
        int maxRedirects = 5) =>
        new()
        {
            Owner = "acme",
            Repository = "guardian-releases",
            Tag = tag,
            MaxRedirects = maxRedirects
        };

    private static HttpUpdateSource Source(
        FakeHandler handler,
        GitHubReleaseSourceOptions? options = null) =>
        new(new HttpClient(handler), options ?? Options());

    private static HttpResponseMessage Ok(byte[] content) =>
        new(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(content)
        };

    private static HttpResponseMessage Redirect(string location) =>
        new(HttpStatusCode.Found)
        {
            Headers =
            {
                Location = new Uri(location, UriKind.RelativeOrAbsolute)
            }
        };

    private static async Task<byte[]> ReadAsync(Stream stream)
    {
        await using var ownedStream = stream;
        using var output = new MemoryStream();

        var buffer = new byte[81920];

        while (true)
        {
            var read = await ownedStream.ReadAsync(buffer.AsMemory());

            if (read == 0)
                break;

            if (output.Length + read > 1_000_000)
            {
                throw new InvalidDataException(
                    "Downloaded content exceeds the test limit.");
            }

            await output.WriteAsync(buffer.AsMemory(0, read));
        }

        return output.ToArray();
    }

    [Fact]
    public async Task OpenManifest_ShouldRequestTheLatestReleaseAsset()
    {
        var handler = new FakeHandler(_ => Ok([1, 2, 3]));

        var content = await ReadAsync(
            await Source(handler).OpenManifestAsync());

        Assert.Equal([1, 2, 3], content);
        Assert.Equal(
            LatestManifestUrl,
            Assert.Single(handler.Requests).ToString());
    }

    [Fact]
    public async Task OpenManifest_WithTag_ShouldRequestThatRelease()
    {
        var handler = new FakeHandler(_ => Ok([1]));

        await ReadAsync(
            await Source(handler, Options(tag: "v1.2.0"))
                .OpenManifestSignatureAsync());

        Assert.Equal(
            "https://github.com/acme/guardian-releases/releases/download/v1.2.0/manifest.sig.json",
            Assert.Single(handler.Requests).ToString());
    }

    [Fact]
    public async Task Open_ShouldFollowGitHubRedirectChainToItsAssetServer()
    {
        var handler = new FakeHandler(request =>
            request.RequestUri!.Host switch
            {
                "github.com" when request.RequestUri.AbsolutePath.Contains("/latest/") =>
                    Redirect("https://github.com/acme/guardian-releases/releases/download/v1.2.0/manifest.json"),

                "github.com" =>
                    Redirect("https://release-assets.githubusercontent.com/asset/manifest.json?token=secret"),

                _ => Ok([7, 7])
            });

        var content = await ReadAsync(
            await Source(handler).OpenManifestAsync());

        Assert.Equal([7, 7], content);
        Assert.Equal(3, handler.Requests.Count);
    }

    [Theory]
    [InlineData("https://evil.example/manifest.json")]
    [InlineData("http://objects.githubusercontent.com/manifest.json")]
    [InlineData("https://user:password@github.com/manifest.json")]
    [InlineData("https://github.com:8443/manifest.json")]
    [InlineData("https://github.com.evil.example/manifest.json")]
    [InlineData("ftp://github.com/manifest.json")]
    public async Task Open_RedirectToDisallowedDestination_ShouldBeRefusedBeforeAnyRequestIsSent(
        string destination)
    {
        var handler = new FakeHandler(_ => Redirect(destination));

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler).OpenManifestAsync());

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task Open_RelativeRedirect_ShouldBeResolvedAndChecked()
    {
        var handler = new FakeHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith(
                "/next",
                StringComparison.Ordinal)
                ? Ok([5])
                : Redirect("/acme/guardian-releases/next"));

        var content = await ReadAsync(
            await Source(handler).OpenManifestAsync());

        Assert.Equal([5], content);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task Open_RedirectLoop_ShouldStopAfterTheConfiguredLimit()
    {
        var handler = new FakeHandler(_ => Redirect(LatestManifestUrl));

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler, Options(maxRedirects: 3))
                .OpenManifestAsync());

        Assert.Equal(4, handler.Requests.Count);
    }

    [Fact]
    public async Task Open_RedirectWithoutDestination_ShouldBeRefused()
    {
        var handler = new FakeHandler(
            _ => new HttpResponseMessage(HttpStatusCode.Found));

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler).OpenManifestAsync());
    }

    [Fact]
    public async Task Open_NotFound_ShouldFailWithHttpError()
    {
        var handler = new FakeHandler(
            _ => new HttpResponseMessage(HttpStatusCode.NotFound));

        await Assert.ThrowsAsync<HttpRequestException>(
            () => Source(handler).OpenManifestAsync());
    }

    [Fact]
    public async Task Open_ClientThatFollowedRedirectsToAnotherHost_ShouldStillBeRefused()
    {
        var handler = new FakeHandler(_ =>
        {
            var response = Ok([1]);

            response.RequestMessage = new HttpRequestMessage(
                HttpMethod.Get,
                "https://evil.example/manifest.json");

            return response;
        });

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler).OpenManifestAsync());
    }

    [Fact]
    public async Task OpenComponent_AnnouncedLengthLargerThanDeclared_ShouldBeRefused()
    {
        var handler = new FakeHandler(_ => Ok(new byte[100]));
        var component = SigningKit.Component(sizeBytes: 99);

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler).OpenComponentAsync(component));
    }

    [Theory]
    [InlineData("..\\evil.bin")]
    [InlineData("sous/dossier.bin")]
    [InlineData("a..b")]
    public async Task OpenComponent_UnsafeFileName_ShouldBeRefusedWithoutAnyRequest(
        string fileName)
    {
        var handler = new FakeHandler(_ => Ok([1]));
        var component = SigningKit.Component(fileName: fileName);

        await Assert.ThrowsAsync<InvalidDataException>(
            () => Source(handler).OpenComponentAsync(component));

        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("bad owner", "repo", null)]
    [InlineData("-owner", "repo", null)]
    [InlineData("owner", "a/b", null)]
    [InlineData("owner", "..", null)]
    [InlineData("owner", "repo", "v1/../x")]
    [InlineData("owner", "repo", "tag with space")]
    public void Constructor_ShouldRefuseInvalidRepositoryCoordinates(
        string owner,
        string repository,
        string? tag)
    {
        var options = new GitHubReleaseSourceOptions
        {
            Owner = owner,
            Repository = repository,
            Tag = tag
        };

        Assert.Throws<ArgumentException>(
            () => new HttpUpdateSource(
                new HttpClient(new FakeHandler(_ => Ok([1]))),
                options));
    }

    private sealed class FakeHandler(
        Func<HttpRequestMessage, HttpResponseMessage> respond)
        : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);

            return Task.FromResult(respond(request));
        }
    }
}
