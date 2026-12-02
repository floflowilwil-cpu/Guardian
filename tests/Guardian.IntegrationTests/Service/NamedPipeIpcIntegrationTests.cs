using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Guardian.AI.Assistant;
using Guardian.Contracts.AI;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Policy;
using Guardian.Contracts.Sandbox;
using Guardian.Contracts.Scanning;
using Guardian.Contracts.Signatures;
using Guardian.Service.Configuration;
using Guardian.Service.Hosting;
using Guardian.Service.Ipc;
using Guardian.Service.Security;
using Guardian.Service.Storage;
using Guardian.Signatures;
using Guardian.Windows.Environment;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Guardian.IntegrationTests.Service;

public class NamedPipeIpcIntegrationTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task NamedPipeServer_EndToEnd_ShouldServeHealthIntegrityAndRealCustomScan()
    {
        var pipeName = $"Guardian.Test.Ipc.{Guid.NewGuid():N}";
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-ipc-int-{Guid.NewGuid():N}");
        var scanDir = Path.Combine(tempRoot, "targets");
        var missingDataDir = Path.Combine(tempRoot, "data-none");
        Directory.CreateDirectory(scanDir);

        try
        {
            await File.WriteAllTextAsync(Path.Combine(scanDir, "doc1.txt"), "benign document 1");
            await File.WriteAllTextAsync(Path.Combine(scanDir, "doc2.txt"), "benign document 2");

            var builder = Host.CreateApplicationBuilder();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GuardianService:IpcPipeName"] = pipeName,
                ["GuardianService:HeartbeatIntervalSeconds"] = "1",
                ["GuardianService:HeartbeatStaleThresholdSeconds"] = "15",
                ["GuardianService:ShutdownTimeoutSeconds"] = "5",
                ["GuardianService:DataDirectoryOverride"] = missingDataDir
            });
            builder.Services.AddSingleton<ILocalAiAssistant>(sp =>
                new LocalAssistantService(sp.GetRequiredService<IAiSecurityGuard>()));
            builder.Services.AddGuardianServiceCore(builder.Configuration);

            using var host = builder.Build();
            await host.StartAsync();

            try
            {
                var sandboxOrchestrator = host.Services.GetRequiredService<ISandboxOrchestrator>();
                var sandboxAvailability = await sandboxOrchestrator.GetAvailabilityAsync();
                Assert.False(string.IsNullOrWhiteSpace(sandboxAvailability.Message));

                var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));

                var ping = await client.PingAsync();
                Assert.True(ping.Success);
                Assert.Contains("pong", ping.PayloadJson, StringComparison.Ordinal);

                var health = await client.GetHealthAsync();
                Assert.NotNull(health);
                var expectedStatus = OperatingSystem.IsWindows()
                    ? GuardianHealthStatus.Healthy
                    : GuardianHealthStatus.Degraded;
                Assert.Equal(expectedStatus, health.OverallStatus);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.HostComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.WatchdogComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.SelfIntegrityComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.SystemMonitorComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.IpcComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.AiComponentName);
                Assert.Contains(health.Components, c => c.ComponentName == GuardianServiceConstants.QuarantineComponentName);

                var sysEvents = await client.GetRecentSystemEventsAsync(10);
                Assert.NotNull(sysEvents);

                var memoryReports = await client.RunMemoryAnalysisAsync(Environment.ProcessId);
                Assert.NotNull(memoryReports);
                var currentProcMemory = Assert.Single(memoryReports);
                Assert.Equal(Environment.ProcessId, currentProcMemory.ProcessId);

                var integrityResp = await client.SendAsync(new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    Guid.NewGuid().ToString("N"),
                    IpcCommandType.RequestSelfIntegrityCheck,
                    DateTimeOffset.UtcNow,
                    Guid.NewGuid().ToString("N")));
                Assert.True(integrityResp.Success);
                var integrityReport = JsonSerializer.Deserialize<SelfIntegrityReportDto>(integrityResp.PayloadJson!, JsonOptions);
                Assert.NotNull(integrityReport);
                Assert.Equal(GuardianHealthStatus.Healthy, integrityReport.Status);

                var (startResp, initialScanStatus) = await client.StartScanAsync(ScanScope.Custom, scanDir);
                Assert.True(startResp.Success);
                Assert.NotNull(initialScanStatus);

                IpcScanStatusDto? completedStatus = null;
                for (var attempt = 0; attempt < 60; attempt++)
                {
                    completedStatus = await client.GetScanStatusAsync();
                    if (completedStatus is { IsRunning: false, LastCompletedSummary: not null })
                    {
                        break;
                    }

                    await Task.Delay(50);
                }

                Assert.NotNull(completedStatus?.LastCompletedSummary);
                Assert.Equal(ScanScope.Custom, completedStatus.LastCompletedSummary.Scope);
                Assert.Equal(2, completedStatus.LastCompletedSummary.FilesScanned);
                Assert.Empty(completedStatus.LastCompletedSummary.Findings);
            }
            finally
            {
                await host.StopAsync();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task NamedPipeServer_ShouldAcceptConcurrentClientRequestsWithoutAccessDenied()
    {
        var pipeName = $"Guardian.Test.Concurrent.{Guid.NewGuid():N}";
        var missingDataDir = Path.Combine(Path.GetTempPath(), $"guardian-ipc-conc-{Guid.NewGuid():N}");
        var errorLogs = new ConcurrentQueue<string>();

        var builder = Host.CreateApplicationBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddProvider(new ErrorCapturingLoggerProvider(errorLogs));
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["GuardianService:IpcPipeName"] = pipeName,
            ["GuardianService:HeartbeatIntervalSeconds"] = "5",
            ["GuardianService:HeartbeatStaleThresholdSeconds"] = "15",
            ["GuardianService:ShutdownTimeoutSeconds"] = "5",
            ["GuardianService:DataDirectoryOverride"] = missingDataDir
        });
        builder.Services.AddGuardianServiceCore(builder.Configuration);

        using var host = builder.Build();
        await host.StartAsync();

        try
        {
            var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));

            var pingTasks = Enumerable.Range(0, 4)
                .Select(_ => client.PingAsync())
                .ToArray();
            var healthTasks = Enumerable.Range(0, 4)
                .Select(_ => client.GetHealthAsync())
                .ToArray();

            var pingResults = await Task.WhenAll(pingTasks);
            var healthResults = await Task.WhenAll(healthTasks);

            Assert.All(pingResults, r => Assert.True(r.Success));
            Assert.All(healthResults, h => Assert.NotNull(h));
            Assert.Empty(errorLogs);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task NamedPipeServer_WithDataStorageQuarantineAndAi_ShouldPersistThreatsAndExecuteAllCommands()
    {
        var pipeName = $"Guardian.Test.FullE2E.{Guid.NewGuid():N}";
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-ipc-e2e-{Guid.NewGuid():N}");
        var scanDir = Path.Combine(tempRoot, "targets");
        var dataDir = Path.Combine(tempRoot, "data");
        Directory.CreateDirectory(scanDir);

        try
        {
            const string canaryPayload = "guardian-integration-malware-canary-v1";
            var canaryPath = Path.Combine(scanDir, "canary.bin");
            var canaryBytes = Encoding.UTF8.GetBytes(canaryPayload);
            await File.WriteAllBytesAsync(canaryPath, canaryBytes);
            var canarySha256 = Convert.ToHexStringLower(SHA256.HashData(canaryBytes));

            var builder = Host.CreateApplicationBuilder();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GuardianService:IpcPipeName"] = pipeName,
                ["GuardianService:HeartbeatIntervalSeconds"] = "1",
                ["GuardianService:HeartbeatStaleThresholdSeconds"] = "15",
                ["GuardianService:ShutdownTimeoutSeconds"] = "5",
                ["GuardianService:DataDirectoryOverride"] = dataDir,
                ["GuardianService:RequireAdminForQuarantineRestoreAndDelete"] = "false"
            });
            builder.Services.AddSingleton<ISignatureProvider>(new InMemorySignatureProvider(
            [
                new SignatureMatch
                {
                    SignatureId = "CANARY-INT-01",
                    Sha256 = canarySha256,
                    ThreatName = "Canary.Integration.Test",
                    ThreatFamily = "Test",
                    Severity = SignalSeverity.High
                }
            ]));
            builder.Services.AddSingleton<ILocalAiAssistant>(sp =>
                new LocalAssistantService(sp.GetRequiredService<IAiSecurityGuard>()));
            builder.Services.AddGuardianServiceCore(builder.Configuration);
            builder.Services.AddGuardianDataStorage();

            using var host = builder.Build();
            await host.StartAsync();

            try
            {
                var sandboxOrchestrator = host.Services.GetRequiredService<ISandboxOrchestrator>();
                var sandboxAvailability = await sandboxOrchestrator.GetAvailabilityAsync();
                Assert.False(string.IsNullOrWhiteSpace(sandboxAvailability.Message));

                var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));

                var policyStatus = await client.GetPolicyStatusAsync();
                Assert.NotNull(policyStatus);
                Assert.Equal("1.0.0", policyStatus.PolicyVersion);
                Assert.Equal(AutonomyLevel.L1, policyStatus.DefaultAutonomyLevel);
                Assert.False(policyStatus.CircuitBreakerOpen);

                var (startResp, _) = await client.StartScanAsync(ScanScope.Custom, scanDir);
                Assert.True(startResp.Success);

                IpcScanStatusDto? scanStatus = null;
                for (var attempt = 0; attempt < 60; attempt++)
                {
                    scanStatus = await client.GetScanStatusAsync();
                    if (scanStatus is { IsRunning: false, LastCompletedSummary: not null })
                    {
                        break;
                    }

                    await Task.Delay(50);
                }

                Assert.NotNull(scanStatus?.LastCompletedSummary);
                Assert.Single(scanStatus.LastCompletedSummary.Findings);

                // Attendre brièvement que la persistance SQLite asynchrone post-scan soit visible.
                PagedResult<ThreatRecordDto>? threats = null;
                for (var attempt = 0; attempt < 20; attempt++)
                {
                    threats = await client.GetThreatsAsync();
                    if (threats is { TotalCount: >= 1 })
                    {
                        break;
                    }

                    await Task.Delay(50);
                }

                Assert.NotNull(threats);
                Assert.True(threats.TotalCount >= 1);
                Assert.Contains(threats.Items, t => t.DisplayName == "Canary.Integration.Test");

                var (qResp, qItem) = await client.QuarantineFileAsync(
                    canaryPath,
                    "Matched Canary-INT-01",
                    "Guardian.Scanner",
                    "Canary.Integration.Test");
                Assert.True(qResp.Success);
                Assert.NotNull(qItem);
                Assert.False(File.Exists(canaryPath));

                var threatsAfterQuarantine = await client.GetThreatsAsync();
                Assert.NotNull(threatsAfterQuarantine);
                Assert.Contains(threatsAfterQuarantine.Items, t =>
                    t.DisplayName == "Canary.Integration.Test" && t.Status == ThreatStatus.Quarantined);

                var listed = await client.ListQuarantineAsync();
                Assert.NotNull(listed);
                Assert.Contains(listed, x => x.Id == qItem.Id);

                var (restResp, restoredPath) = await client.RestoreQuarantineItemAsync(qItem.Id);
                Assert.True(restResp.Success);
                Assert.Equal(canaryPath, restoredPath);
                Assert.True(File.Exists(canaryPath));

                var threatsAfterRestore = await client.GetThreatsAsync();
                Assert.NotNull(threatsAfterRestore);
                Assert.Contains(threatsAfterRestore.Items, t =>
                    t.DisplayName == "Canary.Integration.Test" && t.Status == ThreatStatus.Restored);

                var (qResp2, qItem2) = await client.QuarantineFileAsync(canaryPath, "Re-quarantine before delete");
                Assert.True(qResp2.Success);
                Assert.NotNull(qItem2);

                var (delResp, deleted) = await client.DeleteQuarantineItemAsync(qItem2.Id);
                Assert.True(delResp.Success);
                Assert.True(deleted);

                var threatsAfterDelete = await client.GetThreatsAsync();
                Assert.NotNull(threatsAfterDelete);
                Assert.Contains(threatsAfterDelete.Items, t =>
                    t.DisplayName == "Canary.Integration.Test" && t.Status == ThreatStatus.Resolved);

                var (aiResp, answer) = await client.AskAssistantAsync("Résume l'état des détections");
                Assert.True(aiResp.Success);
                Assert.NotNull(answer);
                Assert.False(string.IsNullOrWhiteSpace(answer.ResponseText));
                Assert.Contains(answer.EvidenceItems, e => e.Contains("signaux récents analysés", StringComparison.OrdinalIgnoreCase));

                var audits = await client.GetAuditEventsAsync();
                Assert.NotNull(audits);
                Assert.True(audits.TotalCount >= 3);
            }
            finally
            {
                await host.StopAsync();
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task NamedPipeServer_StartScanWithExclusions_ShouldExcludeValidFolderAndRejectProtectedSystemFolder()
    {
        var pipeName = $"Guardian.Test.Exclusions.{Guid.NewGuid():N}";
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-ipc-excl-{Guid.NewGuid():N}");
        var scanDir = Path.Combine(tempRoot, "targets");
        var excludedDir = Path.Combine(scanDir, "excluded");
        var activeDir = Path.Combine(scanDir, "active");
        var dataDir = Path.Combine(tempRoot, "data");
        Directory.CreateDirectory(excludedDir);
        Directory.CreateDirectory(activeDir);

        try
        {
            const string canaryPayload = "guardian-exclusion-integration-canary-v1";
            var canaryBytes = Encoding.UTF8.GetBytes(canaryPayload);
            var excludedFile = Path.Combine(excludedDir, "ignored.bin");
            var activeFile = Path.Combine(activeDir, "detected.bin");
            await File.WriteAllBytesAsync(excludedFile, canaryBytes);
            await File.WriteAllBytesAsync(activeFile, canaryBytes);
            var canarySha256 = Convert.ToHexStringLower(SHA256.HashData(canaryBytes));

            var builder = Host.CreateApplicationBuilder();
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GuardianService:IpcPipeName"] = pipeName,
                ["GuardianService:HeartbeatIntervalSeconds"] = "1",
                ["GuardianService:HeartbeatStaleThresholdSeconds"] = "15",
                ["GuardianService:ShutdownTimeoutSeconds"] = "5",
                ["GuardianService:DataDirectoryOverride"] = dataDir
            });
            builder.Services.AddSingleton<ISignatureProvider>(new InMemorySignatureProvider(
            [
                new SignatureMatch
                {
                    SignatureId = "CANARY-EXCL-01",
                    Sha256 = canarySha256,
                    ThreatName = "Canary.Exclusion.Test",
                    ThreatFamily = "Test",
                    Severity = SignalSeverity.High
                }
            ]));
            builder.Services.AddSingleton<ILocalAiAssistant>(sp =>
                new LocalAssistantService(sp.GetRequiredService<IAiSecurityGuard>()));
            builder.Services.AddGuardianServiceCore(builder.Configuration);
            builder.Services.AddGuardianDataStorage();

            using var host = builder.Build();
            await host.StartAsync();

            try
            {
                var client = new NamedPipeIpcClient(pipeName, timeout: TimeSpan.FromSeconds(5));
                var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

                var (startResp, _) = await client.StartScanAsync(
                    ScanScope.Custom,
                    scanDir,
                    excludedFolders: [excludedDir, windowsDir]);
                Assert.True(startResp.Success);

                IpcScanStatusDto? scanStatus = null;
                for (var attempt = 0; attempt < 60; attempt++)
                {
                    scanStatus = await client.GetScanStatusAsync();
                    if (scanStatus is { IsRunning: false, LastCompletedSummary: not null })
                    {
                        break;
                    }

                    await Task.Delay(50);
                }

                var summary = scanStatus?.LastCompletedSummary;
                Assert.NotNull(summary);
                Assert.True(summary.FilesExcluded >= 1);
                Assert.Contains(
                    summary.ActiveExclusions,
                    p => string.Equals(p, Path.GetFullPath(excludedDir), StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrWhiteSpace(windowsDir))
                {
                    Assert.NotEmpty(summary.RejectedExclusions);
                }

                var finding = Assert.Single(summary.Findings);
                Assert.Equal(Path.GetFullPath(activeFile), Path.GetFullPath(finding.FilePath));
            }
            finally
            {
                await host.StopAsync();
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private sealed class ErrorCapturingLoggerProvider(ConcurrentQueue<string> errors) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new ErrorLogger(categoryName, errors);
        public void Dispose() { }

        private sealed class ErrorLogger(string category, ConcurrentQueue<string> errors) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Error;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                if (logLevel >= LogLevel.Error)
                {
                    errors.Enqueue($"{category}: {formatter(state, exception)} {exception?.GetType().Name}");
                }
            }
        }
    }
}
