using System.IO;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Services;

namespace Guardian.Desktop.Tests;

public sealed class ScannerClientSignatureTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "guardian-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    [Fact]
    public async Task MissingSignatureFile_FallsBackToBuiltIn_AndMarksDefinitionsAsNotUpToDate()
    {
        var client = new ScannerGuardianClient(
            new DemoGuardianClient(),
            new ExclusionStore(Path.Combine(_dir, "exclusions.json")),
            Path.Combine(_dir, "absent.json"));

        var snapshot = await client.GetSnapshotAsync();

        Assert.NotNull(client.SignatureWarning);
        Assert.Null(client.SignatureInfo);
        Assert.False(snapshot.DefinitionsUpToDate);
    }

    [Fact]
    public void CorruptedSignatureFile_FallsBackWithAWarning()
    {
        Directory.CreateDirectory(_dir);
        var file = Path.Combine(_dir, "signatures.json");
        File.WriteAllText(file, "{ pas du json");

        var client = new ScannerGuardianClient(
            new DemoGuardianClient(),
            new ExclusionStore(Path.Combine(_dir, "exclusions.json")),
            file);

        Assert.NotNull(client.SignatureWarning);
    }
}
