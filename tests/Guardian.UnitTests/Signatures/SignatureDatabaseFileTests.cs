using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Signatures;
using Guardian.Signatures;

namespace Guardian.UnitTests.Signatures;

public class SignatureDatabaseFileTests
{
    private const string AbcSha256 =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private const string EmptySha256 =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static readonly DateTime Generated = new(2026, 11, 27, 10, 0, 0, DateTimeKind.Utc);

    private sealed class TempDir : IDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("guardian-sig-");

        public string PathOf(string name) => Path.Combine(_dir.FullName, name);

        public void Dispose() => _dir.Delete(true);
    }

    private static SignatureMatch Sig(string id, string sha, string name = "Lab.Known.Sample") => new()
    {
        SignatureId = id,
        Sha256 = sha,
        ThreatName = name,
        ThreatFamily = "LabFamily",
        Severity = SignalSeverity.High
    };

    [Fact]
    public void SaveThenLoad_RoundTrip_PreservesContent()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");

        SignatureDatabaseFile.Save(
            path,
            "2026.11.27.1",
            Generated,
            [Sig("SIG-1", AbcSha256), Sig("SIG-2", EmptySha256, "Lab.Other")]);

        SignatureDatabase database = SignatureDatabaseFile.Load(path);

        Assert.Equal(2, database.Signatures.Count);
        Assert.Equal("2026.11.27.1", database.Info.Version);
        Assert.Equal(Generated, database.Info.GeneratedAtUtc);
        Assert.Equal(2, database.Info.SignatureCount);
        Assert.Contains(
            database.Signatures,
            s => s.SignatureId == "SIG-1" && s.Sha256 == AbcSha256 && s.Severity == SignalSeverity.High);
    }

    [Fact]
    public void Load_TamperedContent_FailsIntegrityCheck()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        SignatureDatabaseFile.Save(path, "1", Generated, [Sig("SIG-1", AbcSha256, "Lab.Other")]);

        string text = File.ReadAllText(path);
        File.WriteAllText(path, text.Replace("Lab.Other", "Lab.Evil"));

        var ex = Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Load(path));
        Assert.Contains("intégrité", ex.Message);
    }

    [Fact]
    public void Load_UnsupportedFormatVersion_Throws()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        SignatureDatabaseFile.Save(path, "1", Generated, [Sig("SIG-1", AbcSha256)]);

        string text = File.ReadAllText(path);
        File.WriteAllText(path, text.Replace("\"formatVersion\": 1", "\"formatVersion\": 2"));

        var ex = Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Load(path));
        Assert.Contains("non supportée", ex.Message);
    }

    [Fact]
    public void Load_DuplicateHash_Throws()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        File.WriteAllText(path, """
            {
              "formatVersion": 1,
              "databaseVersion": "1",
              "generatedAtUtc": "2026-11-27T10:00:00Z",
              "integritySha256": "x",
              "signatures": [
                { "id": "A", "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "name": "N1", "severity": "High" },
                { "id": "B", "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "name": "N2", "severity": "High" }
              ]
            }
            """);

        var ex = Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Load(path));
        Assert.Contains("oublon", ex.Message);
    }

    [Fact]
    public void Load_InvalidHash_Throws()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        File.WriteAllText(path, """
            {
              "formatVersion": 1,
              "databaseVersion": "1",
              "generatedAtUtc": "2026-11-27T10:00:00Z",
              "integritySha256": "x",
              "signatures": [
                { "id": "A", "sha256": "xyz", "name": "N1", "severity": "High" }
              ]
            }
            """);

        var ex = Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Load(path));
        Assert.Contains("SHA-256", ex.Message);
    }

    [Fact]
    public void Load_NotJson_Throws()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        File.WriteAllText(path, "ceci n'est pas du json");

        Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Load(path));
    }

    [Fact]
    public void Load_MissingFile_Throws()
    {
        using var dir = new TempDir();

        Assert.Throws<FileNotFoundException>(
            () => SignatureDatabaseFile.Load(dir.PathOf("absent.json")));
    }

    [Fact]
    public void Save_ForbiddenCharacterInName_Throws()
    {
        using var dir = new TempDir();

        Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Save(
            dir.PathOf("signatures.json"),
            "1",
            Generated,
            [Sig("SIG-1", AbcSha256, "Nom|piégé")]));
    }

    [Fact]
    public void Save_DuplicateIds_Throws()
    {
        using var dir = new TempDir();

        Assert.Throws<SignatureFormatException>(() => SignatureDatabaseFile.Save(
            dir.PathOf("signatures.json"),
            "1",
            Generated,
            [Sig("SIG-1", AbcSha256), Sig("SIG-1", EmptySha256)]));
    }

    [Fact]
    public async Task FromDatabase_FindsSignatureAndExposesVersion()
    {
        using var dir = new TempDir();
        string path = dir.PathOf("signatures.json");
        SignatureDatabaseFile.Save(path, "v42", Generated, [Sig("SIG-1", AbcSha256)]);

        var provider = InMemorySignatureProvider.FromDatabase(SignatureDatabaseFile.Load(path));

        SignatureMatch? match = await provider.FindBySha256Async(AbcSha256);

        Assert.NotNull(match);
        Assert.Equal("v42", provider.GetDatabaseInfo()?.Version);
    }
}
