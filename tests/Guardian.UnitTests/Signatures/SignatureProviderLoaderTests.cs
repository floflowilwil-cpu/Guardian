using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Signatures;
using Guardian.Signatures;

namespace Guardian.UnitTests.Signatures;

public class SignatureProviderLoaderTests
{
    private const string AbcSha256 =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private const string EicarSha256 =
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private static readonly DateTime Generated = new(2026, 11, 28, 9, 0, 0, DateTimeKind.Utc);

    private sealed class TempDir : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("guardian-loader-");

        public string PathOf(string name) => Path.Combine(_dir.FullName, name);

        public void Dispose() => _dir.Delete(true);
    }

    private static SignatureMatch Sig(string id, string sha, string name) => new()
    {
        SignatureId = id,
        Sha256 = sha,
        ThreatName = name,
        Severity = SignalSeverity.High
    };

    private static SignatureMatch[] BuiltIn() => [Sig("EICAR-STANDARD-TEST", EicarSha256, "EICAR-Test-File")];

    [Fact]
    public async Task LoadOrFallback_ValidFile_UsesFileAndExposesVersion()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        SignatureDatabaseFile.Save(path, "2026.11.28.1", Generated, [Sig("SIG-1", AbcSha256, "Lab.Sample")]);

        SignatureLoadResult result = SignatureProviderLoader.LoadOrFallback(path, BuiltIn());

        Assert.Equal(SignatureSource.File, result.Source);
        Assert.Null(result.Warning);
        Assert.Equal("2026.11.28.1", result.Info?.Version);
        Assert.NotNull(await result.Provider.FindBySha256Async(AbcSha256));
        Assert.Null(await result.Provider.FindBySha256Async(EicarSha256));
    }

    [Fact]
    public async Task LoadOrFallback_NoPathConfigured_UsesBuiltInWithWarning()
    {
        SignatureLoadResult result = SignatureProviderLoader.LoadOrFallback(null, BuiltIn());

        Assert.Equal(SignatureSource.BuiltIn, result.Source);
        Assert.NotNull(result.Warning);
        Assert.Null(result.Info);
        Assert.NotNull(await result.Provider.FindBySha256Async(EicarSha256));
    }

    [Fact]
    public void LoadOrFallback_MissingFile_FallsBackWithWarning()
    {
        using var dir = new TempDir();

        SignatureLoadResult result = SignatureProviderLoader.LoadOrFallback(
            dir.PathOf("absent.json"), BuiltIn());

        Assert.Equal(SignatureSource.BuiltIn, result.Source);
        Assert.Contains("introuvable", result.Warning);
    }

    [Fact]
    public void LoadOrFallback_TamperedFile_FallsBackAndMentionsIntegrity()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        SignatureDatabaseFile.Save(path, "1", Generated, [Sig("SIG-1", AbcSha256, "Lab.Sample")]);
        File.WriteAllText(path, File.ReadAllText(path).Replace("Lab.Sample", "Lab.Evil"));

        SignatureLoadResult result = SignatureProviderLoader.LoadOrFallback(path, BuiltIn());

        Assert.Equal(SignatureSource.BuiltIn, result.Source);
        Assert.Contains("intégrité", result.Warning);
    }

    [Fact]
    public void LoadOrFallback_NotJson_FallsBack()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        File.WriteAllText(path, "ceci n'est pas du json");

        SignatureLoadResult result = SignatureProviderLoader.LoadOrFallback(path, BuiltIn());

        Assert.Equal(SignatureSource.BuiltIn, result.Source);
        Assert.NotNull(result.Warning);
    }
}
