using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Health;
using Guardian.Contracts.Network;
using Guardian.Contracts.Quarantine;
using Guardian.Contracts.System;
using Guardian.Quarantine;
using Guardian.Service.Configuration;
using Guardian.Service.Health;
using Guardian.Service.Quarantine;
using Guardian.Windows.Environment;
using Guardian.Windows.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Guardian.UnitTests.Service;

public class GuardianQuarantineHostWorkerTests
{
    [Fact]
    public async Task StartAsync_ShouldCreateRestrictiveDirectoryAndReportHealthAndStopped()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-qworker-{Guid.NewGuid():N}");
        var quarantineDir = Path.Combine(tempRoot, "quarantine");

        try
        {
            var timeProvider = new TestTimeProvider();
            var options = Options.Create(new GuardianServiceOptions
            {
                QuarantineDirectoryOverride = quarantineDir,
                QuarantineRetentionDays = 30,
                HeartbeatIntervalSeconds = 5,
                HeartbeatStaleThresholdSeconds = 20,
                RequiredComponents = [GuardianServiceConstants.QuarantineComponentName]
            });

            var healthService = new GuardianHealthService(options, timeProvider);
            var aclInspector = new WindowsAclInspector();
            var privilegeInspector = new WindowsPrivilegeInspector();

            QuarantineDirectoryResolver.EnsureHardenedDirectory(quarantineDir, aclInspector);
            var quarantineService = new FileQuarantineService(
                quarantineDir,
                new ReversingKeyProtector(),
                new InMemoryJournal());

            using var worker = new GuardianQuarantineHostWorker(
                quarantineService,
                privilegeInspector,
                aclInspector,
                healthService,
                options,
                timeProvider,
                NullLogger<GuardianQuarantineHostWorker>.Instance);

            await worker.StartAsync(CancellationToken.None);

            Assert.True(worker.IsHealthy);
            Assert.NotNull(worker.LastHeartbeatUtc);

            var componentReport = await healthService.GetComponentHealthAsync(GuardianServiceConstants.QuarantineComponentName);
            Assert.NotNull(componentReport);
            var expectedStatus = OperatingSystem.IsWindows()
                ? GuardianHealthStatus.Healthy
                : GuardianHealthStatus.Degraded;
            Assert.Equal(expectedStatus, componentReport.Status);

            if (OperatingSystem.IsWindows())
            {
                var audit = aclInspector.AuditPathAcl(quarantineDir);
                Assert.True(audit.IsRestrictive);
            }

            await worker.StopAsync(CancellationToken.None);

            var stoppedReport = await healthService.GetComponentHealthAsync(GuardianServiceConstants.QuarantineComponentName);
            Assert.NotNull(stoppedReport);
            Assert.Equal(GuardianHealthStatus.Stopped, stoppedReport.Status);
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
    public async Task PurgeExpiredItemsAsync_ShouldDeleteOnlyItemsPastRetentionDays()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-qpurge-{Guid.NewGuid():N}");
        var workDir = Path.Combine(tempRoot, "work");
        var quarantineDir = Path.Combine(tempRoot, "quarantine");
        Directory.CreateDirectory(workDir);

        try
        {
            var initialTime = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
            var timeProvider = new TestTimeProvider(initialTime);
            var options = Options.Create(new GuardianServiceOptions
            {
                QuarantineDirectoryOverride = quarantineDir,
                QuarantineRetentionDays = 30
            });

            var healthService = new GuardianHealthService(options, timeProvider);
            var aclInspector = new WindowsAclInspector();
            QuarantineDirectoryResolver.EnsureHardenedDirectory(quarantineDir, aclInspector);

            var service = new FileQuarantineService(
                quarantineDir,
                new ReversingKeyProtector(),
                new InMemoryJournal());

            var sample1 = Path.Combine(workDir, "old.bin");
            var sample2 = Path.Combine(workDir, "recent.bin");
            await File.WriteAllTextAsync(sample1, "malicious-payload-1");
            await File.WriteAllTextAsync(sample2, "malicious-payload-2");

            var oldItem = await service.QuarantineAsync(new QuarantineRequest
            {
                FilePath = sample1,
                Reason = "Test threat old",
                DetectionEngine = "UnitTest"
            });

            var fakeStore = new TrackingQuarantineService(service, oldItem, DateTime.UtcNow.AddDays(-31));
            await fakeStore.QuarantineAsync(new QuarantineRequest
            {
                FilePath = sample2,
                Reason = "Test threat recent",
                DetectionEngine = "UnitTest"
            });

            var eventRepo = new RecordingEventRepository();

            using var worker = new GuardianQuarantineHostWorker(
                fakeStore,
                new WindowsPrivilegeInspector(),
                aclInspector,
                healthService,
                options,
                new TestTimeProvider(DateTimeOffset.UtcNow),
                NullLogger<GuardianQuarantineHostWorker>.Instance,
                eventRepo);

            var purged = await worker.PurgeExpiredItemsAsync();

            Assert.Equal(1, purged);
            var remaining = await fakeStore.ListAsync();
            var surviving = Assert.Single(remaining);
            Assert.NotEqual(oldItem.Id, surviving.Id);
            Assert.Contains(eventRepo.AuditEvents, e => e.Action == "RetentionPurge" && e.Succeeded);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private sealed class ReversingKeyProtector : IKeyProtector
    {
        public byte[] Protect(byte[] data) => data.Reverse().ToArray();
        public byte[] Unprotect(byte[] protectedData) => protectedData.Reverse().ToArray();
    }

    private sealed class InMemoryJournal : IQuarantineJournal
    {
        public void Write(AuditEventDto entry) { }
    }

    private sealed class TrackingQuarantineService(
        IQuarantineService inner,
        QuarantineItem backdatedItem,
        DateTime overrideOldTimestampUtc) : IQuarantineService
    {
        public Task<QuarantineItem> QuarantineAsync(QuarantineRequest request, CancellationToken cancellationToken = default) =>
            inner.QuarantineAsync(request, cancellationToken);

        public async Task<IReadOnlyList<QuarantineItem>> ListAsync(CancellationToken cancellationToken = default)
        {
            var items = await inner.ListAsync(cancellationToken);
            return items.Select(i => i.Id == backdatedItem.Id ? i with { QuarantinedAtUtc = overrideOldTimestampUtc } : i).ToArray();
        }

        public Task<string> RestoreAsync(Guid id, string? destinationPath = null, CancellationToken cancellationToken = default) =>
            inner.RestoreAsync(id, destinationPath, cancellationToken);

        public Task DeleteAsync(Guid id, CancellationToken cancellationToken = default) =>
            inner.DeleteAsync(id, cancellationToken);
    }

    private sealed class RecordingEventRepository : IEventRepository
    {
        public List<AuditEventDto> AuditEvents { get; } = [];

        public Task AppendSystemEventAsync(SystemSecurityEventDto systemEvent, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task AppendNetworkEventAsync(NetworkEventDto networkEvent, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task AppendAuditEventAsync(AuditEventDto auditEvent, CancellationToken cancellationToken = default)
        {
            AuditEvents.Add(auditEvent);
            return Task.CompletedTask;
        }

        public Task<PagedResult<SystemSecurityEventDto>> QuerySystemEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<SystemSecurityEventDto>([], 0));

        public Task<PagedResult<NetworkEventDto>> QueryNetworkEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<NetworkEventDto>([], 0));

        public Task<PagedResult<AuditEventDto>> QueryAuditEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<AuditEventDto>(AuditEvents, AuditEvents.Count));

        public Task<RetentionPurgeResult> PurgeOlderThanAsync(DateTimeOffset cutoffUtc, bool includeAudit = false, CancellationToken cancellationToken = default) =>
            Task.FromResult(new RetentionPurgeResult(0, 0, 0));
    }
}
