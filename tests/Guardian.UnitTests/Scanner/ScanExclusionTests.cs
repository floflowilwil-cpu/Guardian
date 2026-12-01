using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Scanning;
using Guardian.Scanner;

namespace Guardian.UnitTests.Scanner;

public class ScanExclusionTests
{
    private sealed class ListExclusionProvider : IScanExclusionProvider
    {
        private readonly string[] _paths;

        public ListExclusionProvider(params string[] paths) => _paths = paths;

        public IReadOnlyList<ScanExclusion> GetExclusions() =>
            _paths.Select(p => new ScanExclusion(p, DateTime.UtcNow)).ToList();
    }

    private sealed class ThrowingExclusionProvider : IScanExclusionProvider
    {
        public IReadOnlyList<ScanExclusion> GetExclusions() => throw new IOException("lecture impossible");
    }

    private sealed class RecordingScanner : IFileScanner
    {
        public List<string> ScannedPaths { get; } = [];

        public Task<FileScanResult> ScanAsync(
            FileScanRequest request,
            CancellationToken cancellationToken = default)
        {
            ScannedPaths.Add(request.FilePath);

            return Task.FromResult(new FileScanResult
            {
                FilePath = request.FilePath,
                Verdict = ThreatVerdict.Clean,
                Reasons = []
            });
        }
    }

    private sealed class ListProgress : IProgress<ScanProgressInfo>
    {
        public List<ScanProgressInfo> Reports { get; } = [];

        public void Report(ScanProgressInfo value) => Reports.Add(value);
    }

    private static ScanExclusion Ex(string path) => new(path, DateTime.UtcNow);

    private static string NewTempFolderPath() =>
        Path.Combine(Path.GetTempPath(), "guardian-ex-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void IsExcluded_FileInsideExcludedFolder_RespectsFolderBoundary()
    {
        string root = NewTempFolderPath();
        string cache = Path.Combine(root, "cache");

        ScanExclusionMatcher matcher = ScanExclusionMatcher.Create([Ex(cache)]);

        Assert.True(matcher.IsExcluded(Path.Combine(cache, "a.txt")));
        Assert.True(matcher.IsExcluded(Path.Combine(cache, "sub", "b.txt")));
        Assert.True(matcher.IsExcluded(Path.Combine(root, "CACHE", "a.txt")));
        Assert.False(matcher.IsExcluded(Path.Combine(root, "cache2", "a.txt")));
        Assert.False(matcher.IsExcluded(Path.Combine(root, "autre", "a.txt")));
    }

    [Fact]
    public void Create_DriveRoot_IsRejected()
    {
        string driveRoot = Path.GetPathRoot(Path.GetTempPath())!;

        ScanExclusionMatcher matcher = ScanExclusionMatcher.Create([Ex(driveRoot)]);

        Assert.Empty(matcher.ActivePaths);
        Assert.Single(matcher.RejectedPaths);
        Assert.False(matcher.IsExcluded(Path.Combine(driveRoot, "dossier", "a.txt")));
    }

    [Fact]
    public void Create_WindowsFolderAndSubfolders_AreRejected()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrEmpty(windows))
        {
            return;
        }

        ScanExclusionMatcher matcher = ScanExclusionMatcher.Create(
            [Ex(windows), Ex(Path.Combine(windows, "Temp"))]);

        Assert.Empty(matcher.ActivePaths);
        Assert.Equal(2, matcher.RejectedPaths.Count);
    }

    [Fact]
    public void Create_RelativeBlankOrEmptyPaths_AreRejected()
    {
        ScanExclusionMatcher matcher = ScanExclusionMatcher.Create(
            [Ex(@"dossier\relatif"), Ex("   "), Ex(string.Empty)]);

        Assert.Empty(matcher.ActivePaths);
        Assert.Equal(3, matcher.RejectedPaths.Count);
    }

    [Fact]
    public void Create_DuplicateFolders_AreMerged()
    {
        string cache = Path.Combine(NewTempFolderPath(), "cache");

        ScanExclusionMatcher matcher = ScanExclusionMatcher.Create(
            [Ex(cache), Ex(cache + Path.DirectorySeparatorChar), Ex(cache.ToUpperInvariant())]);

        Assert.Single(matcher.ActivePaths);
    }

    [Fact]
    public void Empty_ExcludesNothing()
    {
        Assert.False(ScanExclusionMatcher.Empty.IsExcluded(Path.Combine(NewTempFolderPath(), "a.txt")));
    }

    [Fact]
    public async Task RunAsync_ExcludedFolder_IsNotScannedAndIsCounted()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("guardian-excl-");
        try
        {
            string keep = Path.Combine(dir.FullName, "keep");
            string skip = Path.Combine(dir.FullName, "skip");
            Directory.CreateDirectory(keep);
            Directory.CreateDirectory(Path.Combine(skip, "sub"));
            File.WriteAllText(Path.Combine(keep, "a.txt"), "a");
            File.WriteAllText(Path.Combine(skip, "b.txt"), "b");
            File.WriteAllText(Path.Combine(skip, "sub", "c.txt"), "c");

            var scanner = new RecordingScanner();
            var orchestrator = new ScanOrchestrator(
                scanner, new DefaultScanTargetResolver(), new ListExclusionProvider(skip));
            var progress = new ListProgress();

            ScanSummary summary = await orchestrator.RunAsync(
                new ScanJobRequest { Scope = ScanScope.Custom, CustomPath = dir.FullName },
                progress);

            Assert.Equal(Path.Combine(keep, "a.txt"), Assert.Single(scanner.ScannedPaths));
            Assert.Equal(1, summary.FilesScanned);
            Assert.Equal(2, summary.FilesExcluded);
            Assert.Contains(
                summary.ActiveExclusions,
                p => string.Equals(p, skip, StringComparison.OrdinalIgnoreCase));
            Assert.Empty(summary.RejectedExclusions);
            Assert.False(summary.ExclusionsLoadFailed);
            Assert.Equal(1, progress.Reports[^1].FilesTotal);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    [Fact]
    public async Task RunAsync_TooBroadExclusion_IsIgnoredAndReported()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("guardian-excl-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "a.txt"), "a");
            File.WriteAllText(Path.Combine(dir.FullName, "b.txt"), "b");
            string driveRoot = Path.GetPathRoot(dir.FullName)!;

            var scanner = new RecordingScanner();
            var orchestrator = new ScanOrchestrator(
                scanner, new DefaultScanTargetResolver(), new ListExclusionProvider(driveRoot));

            ScanSummary summary = await orchestrator.RunAsync(
                new ScanJobRequest { Scope = ScanScope.Custom, CustomPath = dir.FullName });

            Assert.Equal(2, scanner.ScannedPaths.Count);
            Assert.Equal(0, summary.FilesExcluded);
            Assert.Empty(summary.ActiveExclusions);
            Assert.Single(summary.RejectedExclusions);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    [Fact]
    public async Task RunAsync_ProviderFails_ScansEverythingAndReportsTheFailure()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("guardian-excl-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "a.txt"), "a");

            var scanner = new RecordingScanner();
            var orchestrator = new ScanOrchestrator(
                scanner, new DefaultScanTargetResolver(), new ThrowingExclusionProvider());

            ScanSummary summary = await orchestrator.RunAsync(
                new ScanJobRequest { Scope = ScanScope.Custom, CustomPath = dir.FullName });

            Assert.Single(scanner.ScannedPaths);
            Assert.True(summary.ExclusionsLoadFailed);
            Assert.Equal(0, summary.FilesExcluded);
        }
        finally
        {
            dir.Delete(true);
        }
    }

    [Fact]
    public async Task RunAsync_WithoutProvider_BehavesAsBefore()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("guardian-excl-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "a.txt"), "a");

            var scanner = new RecordingScanner();
            var orchestrator = new ScanOrchestrator(scanner, new DefaultScanTargetResolver());

            ScanSummary summary = await orchestrator.RunAsync(
                new ScanJobRequest { Scope = ScanScope.Custom, CustomPath = dir.FullName });

            Assert.Single(scanner.ScannedPaths);
            Assert.Equal(0, summary.FilesExcluded);
            Assert.Empty(summary.ActiveExclusions);
            Assert.Empty(summary.RejectedExclusions);
            Assert.False(summary.ExclusionsLoadFailed);
        }
        finally
        {
            dir.Delete(true);
        }
    }
}
