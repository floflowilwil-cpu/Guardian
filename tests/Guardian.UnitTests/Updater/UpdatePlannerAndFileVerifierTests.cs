using System.Security.Cryptography;
using Guardian.Contracts.Updates;
using Guardian.Updater;

namespace Guardian.UnitTests.Updater;

public class UpdatePlannerAndFileVerifierTests
{
    private static UpdatePlanItem PlanOne(string offeredVersion, string? installedVersion)
    {
        var manifest = SigningKit.Manifest([SigningKit.Component(version: offeredVersion)]);
        var installed = new List<InstalledComponent>
        {
            new(UpdateComponentKind.SignatureDatabase, "signatures", installedVersion)
        };

        return Assert.Single(UpdatePlanner.Plan(manifest, installed));
    }

    [Theory]
    [InlineData("2.0.0", "1.9.9", UpdatePlanDecision.Install, UpdateRejectionReason.None)]
    [InlineData("2.0.0", "2.0.0", UpdatePlanDecision.UpToDate, UpdateRejectionReason.None)]
    [InlineData("2.0.0", "2.0.1", UpdatePlanDecision.Rejected, UpdateRejectionReason.DowngradeNotAllowed)]
    [InlineData("2.0.0", "10.0.0", UpdatePlanDecision.Rejected, UpdateRejectionReason.DowngradeNotAllowed)]
    [InlineData("10.0.0", "9.0.0", UpdatePlanDecision.Install, UpdateRejectionReason.None)]
    [InlineData("2.0.0", null, UpdatePlanDecision.Install, UpdateRejectionReason.None)]
    [InlineData("2.0.0", "n'importe quoi", UpdatePlanDecision.Rejected, UpdateRejectionReason.IncompatibleVersion)]
    public void Plan_ShouldApplyAntiDowngradeRule(
        string offered,
        string? installed,
        UpdatePlanDecision decision,
        UpdateRejectionReason reason)
    {
        var item = PlanOne(offered, installed);

        Assert.Equal(decision, item.Decision);
        Assert.Equal(reason, item.RejectionReason);
    }

    [Fact]
    public void Plan_ShouldDecideEachComponentIndependently()
    {
        var manifest = SigningKit.Manifest(
        [
            SigningKit.Component(name: "signatures", version: "3.0.0"),
            SigningKit.Component(name: "modele", version: "1.0.0", kind: UpdateComponentKind.AiModel, fileName: "modele.bin")
        ]);
        var installed = new List<InstalledComponent>
        {
            new(UpdateComponentKind.SignatureDatabase, "signatures", "2.0.0"),
            new(UpdateComponentKind.AiModel, "modele", "2.0.0")
        };

        var plan = UpdatePlanner.Plan(manifest, installed);

        Assert.Equal(UpdatePlanDecision.Install, plan[0].Decision);
        Assert.Equal(UpdatePlanDecision.Rejected, plan[1].Decision);
    }

    private static async Task<(string Path, UpdateManifestComponent Component)> WriteComponentFileAsync(byte[] content)
    {
        var path = Path.Combine(Path.GetTempPath(), $"guardian-update-{Guid.NewGuid():N}.bin");
        await File.WriteAllBytesAsync(path, content);

        var sha = Convert.ToHexString(SHA256.HashData(content));
        return (path, SigningKit.Component(sha256: sha, sizeBytes: content.Length));
    }

    [Fact]
    public async Task VerifyFile_MatchingFile_ShouldBeAccepted()
    {
        var (path, component) = await WriteComponentFileAsync([1, 2, 3, 4, 5]);

        try
        {
            Assert.Equal(UpdateRejectionReason.None, await UpdateComponentFileVerifier.VerifyAsync(component, path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task VerifyFile_ModifiedContentOfSameSize_ShouldBeRejected()
    {
        var (path, component) = await WriteComponentFileAsync([1, 2, 3, 4, 5]);

        try
        {
            await File.WriteAllBytesAsync(path, [9, 2, 3, 4, 5]);

            Assert.Equal(UpdateRejectionReason.HashMismatch, await UpdateComponentFileVerifier.VerifyAsync(component, path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task VerifyFile_DifferentSizeOrMissingFile_ShouldBeRejected()
    {
        var (path, component) = await WriteComponentFileAsync([1, 2, 3, 4, 5]);

        try
        {
            await File.WriteAllBytesAsync(path, [1, 2, 3]);
            Assert.Equal(UpdateRejectionReason.HashMismatch, await UpdateComponentFileVerifier.VerifyAsync(component, path));
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Equal(UpdateRejectionReason.HashMismatch, await UpdateComponentFileVerifier.VerifyAsync(component, path));
    }
}
