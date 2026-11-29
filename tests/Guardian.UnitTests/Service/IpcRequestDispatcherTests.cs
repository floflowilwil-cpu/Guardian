using System.Text.Json;
using Guardian.AI.Assistant;
using Guardian.AI.SecurityDefense;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Health;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Memory;
using Guardian.Contracts.Network;
using Guardian.Contracts.Quarantine;
using Guardian.Contracts.Scanning;
using Guardian.Contracts.System;
using Guardian.Quarantine;
using Guardian.Scanner;
using Guardian.Service.Configuration;
using Guardian.Service.Health;
using Guardian.Service.Ipc;
using Guardian.Service.Quarantine;
using Guardian.Service.Scanning;
using Guardian.Service.Security;
using Guardian.Service.Watchdog;
using Guardian.Signatures;
using Guardian.SystemMonitor;
using Guardian.SystemMonitor.Configuration;
using Guardian.SystemMonitor.Detection;
using Guardian.SystemMonitor.Events;
using Guardian.SystemMonitor.Sensors;
using Guardian.Windows.Environment;
using Guardian.Windows.Memory;
using Guardian.Windows.Processes;
using Guardian.Windows.Registry;
using Guardian.Windows.Security;
using Guardian.Windows.Services;
using Guardian.Windows.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Guardian.UnitTests.Service;

public class IpcRequestDispatcherTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task DispatchAsync_ShouldValidateVersionCommandAuthorizationAndExecuteScan()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-disp-{Guid.NewGuid():N}");
        var scanDir = Path.Combine(tempRoot, "scan");
        var binDir = Path.Combine(tempRoot, "bin");
        var missingDataDir = Path.Combine(tempRoot, "data-none");
        Directory.CreateDirectory(scanDir);
        Directory.CreateDirectory(binDir);

        try
        {
            await File.WriteAllTextAsync(Path.Combine(scanDir, "sample.txt"), "safe-content");
            await File.WriteAllTextAsync(Path.Combine(binDir, "App.dll"), "binary-bytes");

            var timeProvider = new TestTimeProvider();
            var options = Options.Create(new GuardianServiceOptions
            {
                IntegrityMonitoredDirectory = binDir,
                DataDirectoryOverride = missingDataDir,
                AllowNonAdminInteractiveIpc = false,
                RequiredComponents = [GuardianServiceConstants.HostComponentName]
            });

            var healthService = new GuardianHealthService(options, timeProvider);
            await healthService.ReportComponentHealthAsync(new ComponentHealthReport(
                GuardianServiceConstants.HostComponentName,
                GuardianHealthStatus.Healthy,
                "Healthy",
                timeProvider.GetUtcNow(),
                timeProvider.GetUtcNow(),
                FeatureAvailabilityStatus.Available,
                []));

            var tracker = new WatchdogTracker(options, timeProvider);
            var privilegeInspector = new WindowsPrivilegeInspector();
            var registryAdapter = new WindowsRegistryAdapter();
            var serviceAdapter = new WindowsServiceAdapter();
            var postureReader = new WindowsSecurityPostureReader(privilegeInspector, registryAdapter, serviceAdapter, timeProvider);
            var integrityMonitor = new SelfIntegrityMonitor(
                new WindowsAuthenticodeVerifier(),
                new WindowsAclInspector(),
                privilegeInspector,
                healthService,
                options,
                timeProvider,
                NullLogger<SelfIntegrityMonitor>.Instance);

            var scanner = new FileScanner(new InMemorySignatureProvider([]));
            var orchestrator = new ScanOrchestrator(scanner, new DefaultScanTargetResolver());
            using var scanCoordinator = new ScanExecutionCoordinator(orchestrator, NullLogger<ScanExecutionCoordinator>.Instance);

            var sysMonOptions = Options.Create(new SystemMonitorOptions
            {
                EnableFileSystemWatch = false,
                EnableMemorySweep = false
            });
            var memoryAdapter = new WindowsMemoryAdapter();
            var eventStore = new BoundedSystemEventStore(sysMonOptions);
            using var systemMonitor = new SystemMonitorService(
                new WindowsProcessAdapter(),
                serviceAdapter,
                registryAdapter,
                new WindowsScheduledTaskAdapter(tasksRootOverride: Path.Combine(tempRoot, "no-tasks")),
                postureReader,
                new WindowsAuthenticodeVerifier(),
                memoryAdapter,
                new WindowsRemovableDriveProvider(),
                eventStore,
                new WindowsEtwCapabilityProbe(privilegeInspector),
                sysMonOptions,
                timeProvider,
                NullLogger<SystemMonitorService>.Instance);

            eventStore.Publish(new SystemSecurityEventDto(
                Guid.NewGuid(),
                timeProvider.GetUtcNow(),
                SystemEventCategory.ProcessLifecycle,
                EventSeverity.Info,
                "TestSource",
                Environment.ProcessId,
                "testhost",
                null,
                "Test system event recorded",
                new Dictionary<string, string>()));

            var dispatcher = new IpcRequestDispatcher(
                healthService,
                tracker,
                systemMonitor,
                systemMonitor,
                memoryAdapter,
                integrityMonitor,
                scanCoordinator,
                new IpcReplayGuard(options, timeProvider),
                options,
                timeProvider,
                NullLogger<IpcRequestDispatcher>.Instance);

            var adminClient = new IpcClientContext(@"TEST\Admin", "S-1-5-21-1000", 1234, IsAdministrator: true);
            var standardClient = new IpcClientContext(@"TEST\User", "S-1-5-21-1001", 1235, IsAdministrator: false);

            var badVersion = await dispatcher.DispatchAsync(
                new IpcRequest("9.9", "req-ver", IpcCommandType.Ping, timeProvider.GetUtcNow()),
                adminClient);
            Assert.False(badVersion.Success);
            Assert.Equal(IpcErrorCode.InvalidProtocolVersion, badVersion.ErrorCode);

            var unknownCmd = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "req-unk", IpcCommandType.Unknown, timeProvider.GetUtcNow()),
                adminClient);
            Assert.False(unknownCmd.Success);
            Assert.Equal(IpcErrorCode.UnknownCommand, unknownCmd.ErrorCode);

            var unauthorized = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "req-unauth", IpcCommandType.Ping, timeProvider.GetUtcNow()),
                standardClient);
            Assert.False(unauthorized.Success);
            Assert.Equal(IpcErrorCode.Unauthorized, unauthorized.ErrorCode);

            var ping = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "req-ping", IpcCommandType.Ping, timeProvider.GetUtcNow()),
                adminClient);
            Assert.True(ping.Success);
            Assert.Contains("pong", ping.PayloadJson, StringComparison.Ordinal);

            var health = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "req-health", IpcCommandType.GetHealth, timeProvider.GetUtcNow()),
                adminClient);
            Assert.True(health.Success);
            var healthSnapshot = JsonSerializer.Deserialize<GuardianHealthSnapshot>(health.PayloadJson!, JsonOptions);
            Assert.NotNull(healthSnapshot);
            Assert.Equal(GuardianHealthStatus.Healthy, healthSnapshot.OverallStatus);

            var startScan = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "req-scan",
                    IpcCommandType.StartScan,
                    timeProvider.GetUtcNow(),
                    PayloadJson: JsonSerializer.Serialize(new IpcStartScanPayload(ScanScope.Custom, scanDir), JsonOptions)),
                adminClient);
            Assert.True(startScan.Success);

            IpcScanStatusDto? finalStatus = null;
            for (var attempt = 0; attempt < 50; attempt++)
            {
                var statusResp = await dispatcher.DispatchAsync(
                    new IpcRequest(IpcProtocolConstants.ProtocolVersion, $"req-stat-{attempt}", IpcCommandType.GetScanStatus, timeProvider.GetUtcNow()),
                    adminClient);
                Assert.True(statusResp.Success);
                finalStatus = JsonSerializer.Deserialize<IpcScanStatusDto>(statusResp.PayloadJson!, JsonOptions);
                if (finalStatus is { IsRunning: false, LastCompletedSummary: not null })
                {
                    break;
                }

                await Task.Delay(30);
            }

            Assert.NotNull(finalStatus?.LastCompletedSummary);
            Assert.Equal(1, finalStatus.LastCompletedSummary.FilesScanned);

            var eventsResp = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "req-sysevents",
                    IpcCommandType.GetRecentSystemEvents,
                    timeProvider.GetUtcNow(),
                    PayloadJson: JsonSerializer.Serialize(10, JsonOptions)),
                adminClient);
            Assert.True(eventsResp.Success);
            var recentEvents = JsonSerializer.Deserialize<IReadOnlyList<SystemSecurityEventDto>>(eventsResp.PayloadJson!, JsonOptions);
            Assert.NotNull(recentEvents);
            Assert.Contains(recentEvents, e => e.Summary == "Test system event recorded");

            var memResp = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "req-mem",
                    IpcCommandType.RunMemoryAnalysis,
                    timeProvider.GetUtcNow(),
                    PayloadJson: JsonSerializer.Serialize(Environment.ProcessId, JsonOptions)),
                adminClient);
            Assert.True(memResp.Success);
            var memReports = JsonSerializer.Deserialize<IReadOnlyList<MemoryAnalysisReportDto>>(memResp.PayloadJson!, JsonOptions);
            Assert.NotNull(memReports);
            Assert.Single(memReports);
            Assert.Equal(Environment.ProcessId, memReports[0].ProcessId);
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
    public async Task DispatchAsync_ShouldExecuteQuarantineAssistantThreatsAuditAndEnforceAdminPolicy()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"guardian-disp-ext-{Guid.NewGuid():N}");
        var workDir = Path.Combine(tempRoot, "work");
        var quarantineDir = Path.Combine(tempRoot, "quarantine");
        Directory.CreateDirectory(workDir);

        try
        {
            var suspectFile = Path.Combine(workDir, "suspect.bin");
            await File.WriteAllTextAsync(suspectFile, "suspicious-test-content");

            var timeProvider = new TestTimeProvider();
            var options = Options.Create(new GuardianServiceOptions
            {
                QuarantineDirectoryOverride = quarantineDir,
                DataDirectoryOverride = Path.Combine(tempRoot, "data-none"),
                AllowNonAdminInteractiveIpc = true,
                RequireAdminForQuarantineRestoreAndDelete = true,
                RequiredComponents = [GuardianServiceConstants.HostComponentName]
            });

            var healthService = new GuardianHealthService(options, timeProvider);
            var tracker = new WatchdogTracker(options, timeProvider);
            var privilegeInspector = new WindowsPrivilegeInspector();
            var aclInspector = new WindowsAclInspector();
            var registryAdapter = new WindowsRegistryAdapter();
            var serviceAdapter = new WindowsServiceAdapter();
            var postureReader = new WindowsSecurityPostureReader(privilegeInspector, registryAdapter, serviceAdapter, timeProvider);
            var integrityMonitor = new SelfIntegrityMonitor(
                new WindowsAuthenticodeVerifier(),
                aclInspector,
                privilegeInspector,
                healthService,
                options,
                timeProvider,
                NullLogger<SelfIntegrityMonitor>.Instance);

            var orchestrator = new ScanOrchestrator(new FileScanner(new InMemorySignatureProvider([])), new DefaultScanTargetResolver());
            using var scanCoordinator = new ScanExecutionCoordinator(orchestrator, NullLogger<ScanExecutionCoordinator>.Instance);

            var sysMonOptions = Options.Create(new SystemMonitorOptions
            {
                EnableFileSystemWatch = false,
                EnableMemorySweep = false
            });
            var memoryAdapter = new WindowsMemoryAdapter();
            var eventStore = new BoundedSystemEventStore(sysMonOptions);
            using var systemMonitor = new SystemMonitorService(
                new WindowsProcessAdapter(),
                serviceAdapter,
                registryAdapter,
                new WindowsScheduledTaskAdapter(tasksRootOverride: Path.Combine(tempRoot, "no-tasks")),
                postureReader,
                new WindowsAuthenticodeVerifier(),
                memoryAdapter,
                new WindowsRemovableDriveProvider(),
                eventStore,
                new WindowsEtwCapabilityProbe(privilegeInspector),
                sysMonOptions,
                timeProvider,
                NullLogger<SystemMonitorService>.Instance);

            eventStore.Publish(new SystemSecurityEventDto(
                Guid.NewGuid(),
                timeProvider.GetUtcNow(),
                SystemEventCategory.ProcessLifecycle,
                EventSeverity.Medium,
                "TestSource",
                4242,
                "powershell.exe",
                @"C:\Users\alice\AppData\Local\Temp\drop.ps1",
                "Suspicious temp script launch",
                new Dictionary<string, string>()));

            QuarantineDirectoryResolver.EnsureHardenedDirectory(quarantineDir, aclInspector);
            var quarantineService = new FileQuarantineService(
                quarantineDir,
                new ReversingKeyProtector(),
                new NullQuarantineJournal());
            var assistant = new LocalAssistantService(new AiSecurityGuard());
            var threatRepo = new InMemoryThreatRepo();
            await threatRepo.UpsertAsync(new ThreatRecordDto(
                Guid.NewGuid(),
                timeProvider.GetUtcNow(),
                timeProvider.GetUtcNow(),
                "TestThreat.A",
                ThreatVerdict.Malicious,
                92,
                ThreatStatus.Detected,
                "Signature",
                suspectFile,
                "abc123",
                []));
            var eventRepo = new InMemoryEventRepo();

            var dispatcher = new IpcRequestDispatcher(
                healthService,
                tracker,
                systemMonitor,
                systemMonitor,
                memoryAdapter,
                integrityMonitor,
                scanCoordinator,
                new IpcReplayGuard(options, timeProvider),
                options,
                timeProvider,
                NullLogger<IpcRequestDispatcher>.Instance,
                quarantineService,
                assistant,
                threatRepo,
                eventRepo,
                privilegeInspector);

            var adminClient = new IpcClientContext(@"TEST\Admin", "S-1-5-21-1000", 1234, IsAdministrator: true);
            var standardClient = new IpcClientContext(@"TEST\User", "S-1-5-21-1001", 1235, IsAdministrator: false);

            var protectedReject = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-sys-reject",
                    IpcCommandType.QuarantineFile,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-1",
                    PayloadJson: JsonSerializer.Serialize(
                        new IpcQuarantineFilePayload(
                            Path.Combine(AppContext.BaseDirectory, "Guardian.Service.dll"),
                            "Blocked self-quarantine test"),
                        JsonOptions)),
                standardClient);
            Assert.False(protectedReject.Success);
            Assert.Equal(IpcErrorCode.InvalidRequest, protectedReject.ErrorCode);

            var qResp = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-add",
                    IpcCommandType.QuarantineFile,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-2",
                    PayloadJson: JsonSerializer.Serialize(
                        new IpcQuarantineFilePayload(suspectFile, "Unit test threat", "UnitTest", "TestThreat.A"),
                        JsonOptions)),
                standardClient);
            Assert.True(qResp.Success);
            var qItem = JsonSerializer.Deserialize<QuarantineItem>(qResp.PayloadJson!, JsonOptions);
            Assert.NotNull(qItem);
            Assert.False(File.Exists(suspectFile));

            var listResp = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "q-list", IpcCommandType.ListQuarantine, timeProvider.GetUtcNow(), Nonce: "n-3"),
                standardClient);
            Assert.True(listResp.Success);
            var listed = JsonSerializer.Deserialize<IReadOnlyList<QuarantineItem>>(listResp.PayloadJson!, JsonOptions);
            Assert.NotNull(listed);
            Assert.Single(listed);

            var deniedRestore = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-rest-deny",
                    IpcCommandType.RestoreQuarantineItem,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-4",
                    PayloadJson: JsonSerializer.Serialize(new IpcQuarantineItemIdPayload(qItem.Id), JsonOptions)),
                standardClient);
            Assert.False(deniedRestore.Success);
            Assert.Equal(IpcErrorCode.Unauthorized, deniedRestore.ErrorCode);

            var deniedDelete = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-del-deny",
                    IpcCommandType.DeleteQuarantineItem,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-5",
                    PayloadJson: JsonSerializer.Serialize(new IpcQuarantineItemIdPayload(qItem.Id), JsonOptions)),
                standardClient);
            Assert.False(deniedDelete.Success);
            Assert.Equal(IpcErrorCode.Unauthorized, deniedDelete.ErrorCode);

            var adminRestore = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-rest-ok",
                    IpcCommandType.RestoreQuarantineItem,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-6",
                    PayloadJson: JsonSerializer.Serialize(new IpcQuarantineItemIdPayload(qItem.Id), JsonOptions)),
                adminClient);
            Assert.True(adminRestore.Success);
            Assert.True(File.Exists(suspectFile));

            var qResp2 = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-add-2",
                    IpcCommandType.QuarantineFile,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-7",
                    PayloadJson: JsonSerializer.Serialize(new IpcQuarantineFilePayload(suspectFile, "Re-quarantine"), JsonOptions)),
                adminClient);
            Assert.True(qResp2.Success);
            var qItem2 = JsonSerializer.Deserialize<QuarantineItem>(qResp2.PayloadJson!, JsonOptions)!;

            var adminDelete = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "q-del-ok",
                    IpcCommandType.DeleteQuarantineItem,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-8",
                    PayloadJson: JsonSerializer.Serialize(new IpcQuarantineItemIdPayload(qItem2.Id), JsonOptions)),
                adminClient);
            Assert.True(adminDelete.Success);

            var aiResp = await dispatcher.DispatchAsync(
                new IpcRequest(
                    IpcProtocolConstants.ProtocolVersion,
                    "ai-ask",
                    IpcCommandType.AskAssistant,
                    timeProvider.GetUtcNow(),
                    Nonce: "n-9",
                    PayloadJson: JsonSerializer.Serialize(new IpcAskAssistantPayload("Quel est le niveau de menace ?"), JsonOptions)),
                standardClient);
            Assert.True(aiResp.Success);
            var answer = JsonSerializer.Deserialize<AssistantResponse>(aiResp.PayloadJson!, JsonOptions);
            Assert.NotNull(answer);
            Assert.False(string.IsNullOrWhiteSpace(answer.ResponseText));

            var threatsResp = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "data-threats", IpcCommandType.GetThreats, timeProvider.GetUtcNow(), Nonce: "n-10"),
                standardClient);
            Assert.True(threatsResp.Success);
            var threats = JsonSerializer.Deserialize<PagedResult<ThreatRecordDto>>(threatsResp.PayloadJson!, JsonOptions);
            Assert.NotNull(threats);
            Assert.Equal(1, threats.TotalCount);

            var auditResp = await dispatcher.DispatchAsync(
                new IpcRequest(IpcProtocolConstants.ProtocolVersion, "data-audit", IpcCommandType.GetAuditEvents, timeProvider.GetUtcNow(), Nonce: "n-11"),
                standardClient);
            Assert.True(auditResp.Success);
            var audits = JsonSerializer.Deserialize<PagedResult<AuditEventDto>>(auditResp.PayloadJson!, JsonOptions);
            Assert.NotNull(audits);
            Assert.True(audits.TotalCount >= 4);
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

    private sealed class NullQuarantineJournal : IQuarantineJournal
    {
        public void Write(AuditEventDto entry) { }
    }

    private sealed class InMemoryThreatRepo : IThreatRepository
    {
        private readonly List<ThreatRecordDto> _items = [];

        public Task UpsertAsync(ThreatRecordDto threat, CancellationToken cancellationToken = default)
        {
            _items.Add(threat);
            return Task.CompletedTask;
        }

        public Task<ThreatRecordDto?> GetByIdAsync(Guid threatId, CancellationToken cancellationToken = default) =>
            Task.FromResult(_items.FirstOrDefault(x => x.ThreatId == threatId));

        public Task<PagedResult<ThreatRecordDto>> QueryAsync(ThreatQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<ThreatRecordDto>(_items.Skip(query.Skip).Take(query.Take).ToArray(), _items.Count));

        public Task<bool> UpdateStatusAsync(Guid threatId, ThreatStatus newStatus, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);

        public Task<bool> AddEvidenceAsync(Guid threatId, ThreatEvidenceDto evidence, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);

        public Task<int> PurgeClosedOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);
    }

    private sealed class InMemoryEventRepo : IEventRepository
    {
        private readonly List<AuditEventDto> _audits = [];

        public Task AppendSystemEventAsync(SystemSecurityEventDto systemEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task AppendNetworkEventAsync(NetworkEventDto networkEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task AppendAuditEventAsync(AuditEventDto auditEvent, CancellationToken cancellationToken = default)
        {
            _audits.Add(auditEvent);
            return Task.CompletedTask;
        }

        public Task<PagedResult<SystemSecurityEventDto>> QuerySystemEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<SystemSecurityEventDto>([], 0));

        public Task<PagedResult<NetworkEventDto>> QueryNetworkEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<NetworkEventDto>([], 0));

        public Task<PagedResult<AuditEventDto>> QueryAuditEventsAsync(EventQuery query, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PagedResult<AuditEventDto>(_audits.Skip(query.Skip).Take(query.Take).ToArray(), _audits.Count));

        public Task<RetentionPurgeResult> PurgeOlderThanAsync(DateTimeOffset cutoffUtc, bool includeAudit = false, CancellationToken cancellationToken = default) =>
            Task.FromResult(new RetentionPurgeResult(0, 0, 0));
    }
}
