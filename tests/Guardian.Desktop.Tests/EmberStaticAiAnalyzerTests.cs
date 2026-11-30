using System.IO;
using Guardian.Desktop.Services;

namespace Guardian.Desktop.Tests;

public sealed class EmberStaticAiAnalyzerTests
{
    [Fact]
    public void MissingModel_IsReportedAsUnavailable_WithAReadableMessage()
    {
        using var analyzer = new EmberStaticAiAnalyzer(Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N") + ".onnx"));

        Assert.False(analyzer.IsAvailable);
        Assert.False(string.IsNullOrWhiteSpace(analyzer.StatusMessage));
    }

    [Fact]
    public async Task MissingModel_AnalyzeThrowsInvalidOperation()
    {
        using var analyzer = new EmberStaticAiAnalyzer(Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid().ToString("N") + ".onnx"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => analyzer.AnalyzeAsync(@"C:\Windows\notepad.exe"));
    }

    [Fact]
    public void InvalidModelFile_IsReportedAsUnavailable()
    {
        var file = Path.Combine(Path.GetTempPath(), "invalid-" + Guid.NewGuid().ToString("N") + ".onnx");
        File.WriteAllText(file, "ceci n'est pas un modèle ONNX");
        try
        {
            using var analyzer = new EmberStaticAiAnalyzer(file);

            Assert.False(analyzer.IsAvailable);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
