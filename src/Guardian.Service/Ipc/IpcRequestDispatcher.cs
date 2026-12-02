using System.Text;
using System.Text.Json;
using Guardian.Contracts.AI;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Health;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Memory;
using Guardian.Contracts.Network;
using Guardian.Contracts.Quarantine;
using Guardian.Contracts.Updates;
using Guardian.Contracts.Policy;
using Guardian.Contracts.System;
using Guardian.Policy;
using Guardian.Service.Configuration;
using Guardian.Service.Quarantine;
using Guardian.Service.Scanning;
using Guardian.Service.Security;
using Guardian.Service.Watchdog;
using Guardian.Updater;
using Guardian.Windows.Environment;
using Guardian.AI.Classification;
using Guardian.AI.Assistant;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Guardian.Service.Ipc;

/// <summary>
/// Valide, autorise, journalise (sans fuite de données sensibles) et exécute les commandes IPC typées.
/// </summary>
public sealed class IpcRequestDispatcher : IIpcRequestDispatcher
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly IGuardianHealthService _healthService;
    private readonly WatchdogTracker _watchdogTracker;
    private readonly ISystemMonitor _systemMonitor;
    private readonly IBehaviorMonitor _behaviorMonitor;
    private readonly IMemoryAnalyzer _memoryAnalyzer;
    private readonly ISelfIntegrityMonitor _selfIntegrityMonitor;
    private readonly IScanExecutionCoordinator _scanCoordinator;
    private readonly IpcReplayGuard _replayGuard;
    private readonly IOptions<GuardianServiceOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<IpcRequestDispatcher> _logger;
    private readonly IQuarantineService? _quarantineService;
    private readonly ILocalAiAssistant? _localAssistant;
    private readonly IThreatRepository? _threatRepository;
    private readonly IEventRepository? _eventRepository;
    private readonly IWindowsPrivilegeInspector? _privilegeInspector;
    private readonly IEmberV2DetectionService? _emberDetectionService;
    private readonly INetworkMonitor? _networkMonitor;
    private readonly ISignalCorrelator? _signalCorrelator;
    private readonly IUpdateStagingService? _updateStagingService;
    private readonly UpdateDownloadJobCoordinator? _updateDownloadJobs;
    private readonly IPolicyEngine _policyEngine;

    /// <summary>
    /// Initialise le répartiteur de commandes IPC locales.
    /// </summary>
    /// <param name="healthService">Service central de santé Guardian.</param>
    /// <param name="watchdogTracker">Suivi d'état du watchdog.</param>
    /// <param name="systemMonitor">Moniteur système en lecture seule (processus, services, persistance, posture).</param>
    /// <param name="behaviorMonitor">Moniteur comportemental temps réel en mémoire bornée.</param>
    /// <param name="memoryAnalyzer">Analyseur défensif des métadonnées mémoire.</param>
    /// <param name="selfIntegrityMonitor">Moniteur d'auto-intégrité.</param>
    /// <param name="scanCoordinator">Coordinateur d'analyses de fichiers.</param>
    /// <param name="replayGuard">Protection anti-rejeu IPC.</param>
    /// <param name="options">Options validées du service.</param>
    /// <param name="timeProvider">Fournisseur d'horloge injecté.</param>
    /// <param name="logger">Journaliseur d'audit structuré.</param>
    /// <param name="quarantineService">Service optionnel de quarantaine chiffrée.</param>
    /// <param name="localAssistant">Assistant IA local optionnel.</param>
    /// <param name="threatRepository">Référentiel optionnel de menaces persistées.</param>
    /// <param name="eventRepository">Référentiel optionnel d'événements et audits.</param>
    /// <param name="privilegeInspector">Inspecteur optionnel des chemins standards Windows.</param>
    /// <param name="emberDetectionService">Service EMBER v2 optionnel chargé de l'analyse passive des fichiers.</param>
    /// <param name="networkMonitor">Moniteur réseau optionnel fournissant les connexions observées.</param>
    /// <param name="signalCorrelator">Moteur optionnel de corrélation des signaux système et réseau.</param>
    /// <param name="updateStagingService">Service optionnel de vérification et de staging des paquets signés.</param>
    /// <param name="updateDownloadJobs">Coordinateur optionnel des téléchargements asynchrones de paquets.</param>
    /// <param name="policyEngine">Moteur de politiques Guardian optionnel.</param>
    public IpcRequestDispatcher(
        IGuardianHealthService healthService,
        WatchdogTracker watchdogTracker,
        ISystemMonitor systemMonitor,
        IBehaviorMonitor behaviorMonitor,
        IMemoryAnalyzer memoryAnalyzer,
        ISelfIntegrityMonitor selfIntegrityMonitor,
        IScanExecutionCoordinator scanCoordinator,
        IpcReplayGuard replayGuard,
        IOptions<GuardianServiceOptions> options,
        TimeProvider timeProvider,
        ILogger<IpcRequestDispatcher> logger,
        IQuarantineService? quarantineService = null,
        ILocalAiAssistant? localAssistant = null,
        IThreatRepository? threatRepository = null,
        IEventRepository? eventRepository = null,
        IWindowsPrivilegeInspector? privilegeInspector = null,
        IEmberV2DetectionService? emberDetectionService = null,
        INetworkMonitor? networkMonitor = null,
        ISignalCorrelator? signalCorrelator = null,
        IUpdateStagingService? updateStagingService = null,
        UpdateDownloadJobCoordinator? updateDownloadJobs = null,
        IPolicyEngine? policyEngine = null)
    {
        _healthService = healthService ?? throw new ArgumentNullException(nameof(healthService));
        _watchdogTracker = watchdogTracker ?? throw new ArgumentNullException(nameof(watchdogTracker));
        _systemMonitor = systemMonitor ?? throw new ArgumentNullException(nameof(systemMonitor));
        _behaviorMonitor = behaviorMonitor ?? throw new ArgumentNullException(nameof(behaviorMonitor));
        _memoryAnalyzer = memoryAnalyzer ?? throw new ArgumentNullException(nameof(memoryAnalyzer));
        _selfIntegrityMonitor = selfIntegrityMonitor ?? throw new ArgumentNullException(nameof(selfIntegrityMonitor));
        _scanCoordinator = scanCoordinator ?? throw new ArgumentNullException(nameof(scanCoordinator));
        _replayGuard = replayGuard ?? throw new ArgumentNullException(nameof(replayGuard));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _quarantineService = quarantineService;
        _localAssistant = localAssistant;
        _threatRepository = threatRepository;
        _eventRepository = eventRepository;
        _privilegeInspector = privilegeInspector;
        _emberDetectionService = emberDetectionService;
        _networkMonitor = networkMonitor;
        _signalCorrelator = signalCorrelator;
        _updateStagingService = updateStagingService;
        _updateDownloadJobs = updateDownloadJobs;
        _policyEngine = policyEngine ?? CreateDefaultPolicyEngine(_options.Value, ResolveQuarantineRoot(), _timeProvider);
    }

    /// <inheritdoc />
    public async Task<IpcResponse> DispatchAsync(
        IpcRequest request,
        IpcClientContext clientContext,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(clientContext);
        cancellationToken.ThrowIfCancellationRequested();

        var now = _timeProvider.GetUtcNow();

        if (!string.Equals(request.ProtocolVersion, IpcProtocolConstants.ProtocolVersion, StringComparison.Ordinal))
        {
            return Failure(
                request.RequestId,
                IpcErrorCode.InvalidProtocolVersion,
                $"Unsupported IPC protocol version '{request.ProtocolVersion}'.",
                now);
        }

        if (string.IsNullOrWhiteSpace(request.RequestId))
        {
            return Failure(
                string.Empty,
                IpcErrorCode.InvalidRequest,
                "RequestId must not be empty.",
                now);
        }

        if (!Enum.IsDefined(request.Command) || request.Command == IpcCommandType.Unknown)
        {
            return Failure(
                request.RequestId,
                IpcErrorCode.UnknownCommand,
                $"Command '{request.Command}' is not allowed.",
                now);
        }

        if (!_replayGuard.TryValidate(request, out var replayReason))
        {
            _logger.LogWarning(
                "IPC replay check rejected request {RequestId} ({Command}) from {Identity}.",
                request.RequestId,
                request.Command,
                clientContext.IdentityName);

            return Failure(
                request.RequestId,
                IpcErrorCode.ReplayDetected,
                replayReason ?? "Replay detected.",
                now);
        }

        if (!_options.Value.AllowNonAdminInteractiveIpc && !clientContext.IsAdministrator)
        {
            _logger.LogWarning(
                "IPC authorization denied command {Command} for non-admin client {Identity} (PID {Pid}).",
                request.Command,
                clientContext.IdentityName,
                clientContext.ClientProcessId);

            return Failure(
                request.RequestId,
                IpcErrorCode.Unauthorized,
                "Administrator privileges are required for IPC access by current policy.",
                now);
        }

        _logger.LogInformation(
            "IPC audit: executing {Command} (RequestId={RequestId}, Client={Identity}, Pid={Pid}, IsAdmin={IsAdmin}).",
            request.Command,
            request.RequestId,
            clientContext.IdentityName,
            clientContext.ClientProcessId,
            clientContext.IsAdministrator);

        try
        {
            return await ExecuteCommandAsync(request, clientContext, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Failure(
                request.RequestId,
                IpcErrorCode.Timeout,
                "The IPC command timed out or was canceled.",
                _timeProvider.GetUtcNow());
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "IPC command {Command} failed for request {RequestId}.", request.Command, request.RequestId);
            return Failure(
                request.RequestId,
                IpcErrorCode.InternalError,
                "An internal error occurred while executing the IPC command.",
                _timeProvider.GetUtcNow());
        }
    }

    private async Task<IpcResponse> ExecuteCommandAsync(
        IpcRequest request,
        IpcClientContext clientContext,
        CancellationToken cancellationToken)
    {
        var now = _timeProvider.GetUtcNow();

        switch (request.Command)
        {
            case IpcCommandType.Ping:
                return Success(request.RequestId, JsonSerializer.Serialize("pong", JsonOptions), now);

            case IpcCommandType.AnalyzeEmberFile:
            {
                if (_emberDetectionService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "EMBER v2 is not configured on this service.", now);
                }

                if (!TryDeserialize<IpcAnalyzeEmberFilePayload>(request.PayloadJson, out var payload) ||
                    payload is null || string.IsNullOrWhiteSpace(payload.FilePath) || payload.FilePath.Length > 32768)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest,
                        "A valid IpcAnalyzeEmberFilePayload with a file path is required.", now);
                }

                string fullPath;
                try
                {
                    fullPath = Path.GetFullPath(payload.FilePath);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "File path is invalid.", now);
                }

                var file = new FileInfo(fullPath);
                if (!file.Exists || file.Length <= 0 || file.Length > 128L * 1024 * 1024)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest,
                        "The file is missing, empty, or exceeds the 128 MiB analysis limit.", now);
                }

                var result = await _emberDetectionService.AnalyzeFileAsync(fullPath, cancellationToken).ConfigureAwait(false);
                var dto = new EmberDetectionResult
                {
                    Sha256 = result.Sha256,
                    SchemaId = result.SchemaId,
                    ModelVersion = result.ModelVersion,
                    RawMaliciousScore = result.RawMaliciousScore,
                    IsCalibrated = result.IsCalibrated,
                    SignalKind = result.SignalKind,
                    CanBlockAutomatically = result.CanBlockAutomatically
                };

                await AppendAuditSafeAsync(new AuditEventDto(
                    Guid.NewGuid(), _timeProvider.GetUtcNow(), "AI", nameof(IpcCommandType.AnalyzeEmberFile),
                    clientContext.IdentityName, result.Sha256, true,
                    $"Model={result.ModelVersion}; Calibrated={result.IsCalibrated}"), cancellationToken).ConfigureAwait(false);

                return Success(request.RequestId, JsonSerializer.Serialize(dto, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetActiveNetworkConnections:
            {
                if (_networkMonitor is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "Network monitoring is not configured on this service.", now);
                }

                var connections = await _networkMonitor.GetActiveConnectionsAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, SerializeWithinIpcBudget(connections, 256), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.CheckForUpdates:
            {
                if (_updateStagingService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "Signed updates are not configured. Set Updates:ManifestUri to an HTTPS manifest.json URL.", now);
                }

                var result = await _updateStagingService.CheckForUpdatesAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(result, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.DownloadUpdate:
            {
                if (_updateStagingService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "Signed updates are not configured on this service.", now);
                }

                if (!TryDeserialize<IpcDownloadUpdatePayload>(request.PayloadJson, out var payload) ||
                    payload is null || !Enum.IsDefined(payload.Kind) || payload.Kind == UpdateComponentKind.Unknown ||
                    string.IsNullOrWhiteSpace(payload.Name) || payload.Name.Length > 128 ||
                    string.IsNullOrWhiteSpace(payload.Version) || payload.Version.Length > 64)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest,
                        "A valid signed update component selection is required.", now);
                }

                if (_updateDownloadJobs is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "Update download workers are not available.", now);
                }

                var job = _updateDownloadJobs.Start(payload);
                return Success(request.RequestId, JsonSerializer.Serialize(job, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetUpdateDownloadJob:
            {
                if (_updateDownloadJobs is null ||
                    !TryDeserialize<IpcUpdateDownloadJobPayload>(request.PayloadJson, out var payload) ||
                    payload is null || payload.JobId == Guid.Empty)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest,
                        "A valid update download job ID is required.", now);
                }

                var job = _updateDownloadJobs.Get(payload.JobId);
                return job is null
                    ? Failure(request.RequestId, IpcErrorCode.InvalidRequest, "Update download job was not found.", now)
                    : Success(request.RequestId, JsonSerializer.Serialize(job, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.CorrelateRecentSignals:
            {
                if (_signalCorrelator is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.ServiceDegraded,
                        "Signal correlation is not configured on this service.", now);
                }

                var events = await _behaviorMonitor.GetRecentEventsAsync(50, cancellationToken).ConfigureAwait(false);
                var signals = events.Select(MapToSecuritySignal).ToList();
                if (_networkMonitor is not null)
                {
                    var networkEvents = await _networkMonitor.GetRecentEventsAsync(50, cancellationToken).ConfigureAwait(false);
                    signals.AddRange(networkEvents.Select(MapToSecuritySignal));
                }

                var graph = await _signalCorrelator.CorrelateSignalsAsync(signals, cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(graph, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetHealth:
            {
                var snapshot = await _healthService.GetOverallHealthAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(snapshot, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetComponentHealth:
            {
                if (!TryDeserialize<string>(request.PayloadJson, out var componentName) ||
                    string.IsNullOrWhiteSpace(componentName))
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid JSON string component name is required.", now);
                }

                var report = await _healthService.GetComponentHealthAsync(componentName, cancellationToken).ConfigureAwait(false);
                var payload = report is null ? null : JsonSerializer.Serialize(report, JsonOptions);
                return Success(request.RequestId, payload, _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetWatchdogStatus:
            {
                var snapshot = _watchdogTracker.CaptureSnapshot();
                return Success(request.RequestId, JsonSerializer.Serialize(snapshot, JsonOptions), now);
            }

            case IpcCommandType.GetSecurityPosture:
            {
                var posture = await _systemMonitor.GetSecurityPostureAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(posture, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetProcesses:
            {
                var processes = await _systemMonitor.GetProcessesAsync(includeModules: false, cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(processes, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetServices:
            {
                var services = await _systemMonitor.GetServicesAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(services, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetStartupEntries:
            {
                var entries = await _systemMonitor.GetStartupEntriesAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(entries, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.RequestSelfIntegrityCheck:
            {
                var report = await _selfIntegrityMonitor.VerifyIntegrityAsync(cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(report, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.StartScan:
            {
                if (!TryDeserialize<IpcStartScanPayload>(request.PayloadJson, out var scanPayload) || scanPayload is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid IpcStartScanPayload JSON object is required.", now);
                }

                var (accepted, message, status) = await _scanCoordinator
                    .StartScanAsync(scanPayload.Scope, scanPayload.CustomPath, scanPayload.ExcludedFolders, CancellationToken.None)
                    .ConfigureAwait(false);

                var statusJson = JsonSerializer.Serialize(status, JsonOptions);
                return accepted
                    ? Success(request.RequestId, statusJson, _timeProvider.GetUtcNow())
                    : new IpcResponse(
                        ProtocolVersion: IpcProtocolConstants.ProtocolVersion,
                        RequestId: request.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCode.InvalidRequest,
                        ErrorMessage: message,
                        TimestampUtc: _timeProvider.GetUtcNow(),
                        PayloadJson: statusJson);
            }

            case IpcCommandType.GetScanStatus:
            {
                var status = _scanCoordinator.GetStatus();
                return Success(request.RequestId, JsonSerializer.Serialize(status, JsonOptions), now);
            }

            case IpcCommandType.CancelScan:
            {
                _ = _scanCoordinator.CancelActiveScan();
                var status = _scanCoordinator.GetStatus();
                return Success(request.RequestId, JsonSerializer.Serialize(status, JsonOptions), now);
            }

            case IpcCommandType.GetRecentSystemEvents:
            {
                var maxCount = 50;
                if (!string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    if (!TryDeserialize<int>(request.PayloadJson, out var requestedCount))
                    {
                        return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "PayloadJson must be empty or a valid integer count.", now);
                    }

                    maxCount = requestedCount;
                }

                var clampedCount = Math.Clamp(maxCount, 1, 100);
                var events = await _behaviorMonitor.GetRecentEventsAsync(clampedCount, cancellationToken).ConfigureAwait(false);
                return Success(request.RequestId, JsonSerializer.Serialize(events, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.RunMemoryAnalysis:
            {
                if (!string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    if (!TryDeserialize<int>(request.PayloadJson, out var processId) || processId <= 0)
                    {
                        return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "PayloadJson must be empty or a positive integer process ID.", now);
                    }

                    var singleReport = await _memoryAnalyzer.AnalyzeProcessAsync(processId, cancellationToken).ConfigureAwait(false);
                    return Success(request.RequestId, JsonSerializer.Serialize(new[] { singleReport }, JsonOptions), _timeProvider.GetUtcNow());
                }

                var allReports = await _memoryAnalyzer.ScanAllAccessibleProcessesAsync(cancellationToken).ConfigureAwait(false);
                var ordered = allReports
                    .OrderByDescending(r => r.Signals.Count > 0)
                    .ThenBy(r => r.ProcessId)
                    .ToArray();

                var payloadJson = SerializeWithinIpcBudget<MemoryAnalysisReportDto>(ordered, maxInitialItems: 80);
                return Success(request.RequestId, payloadJson, _timeProvider.GetUtcNow());
            }

            case IpcCommandType.ListQuarantine:
            {
                if (_quarantineService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InternalError, "Quarantine service is not available.", now);
                }

                var items = await _quarantineService.ListAsync(cancellationToken).ConfigureAwait(false);
                var payloadJson = SerializeWithinIpcBudget(items, items.Count);
                return Success(request.RequestId, payloadJson, _timeProvider.GetUtcNow());
            }

            case IpcCommandType.QuarantineFile:
            {
                if (_quarantineService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InternalError, "Quarantine service is not available.", now);
                }

                if (!TryDeserialize<IpcQuarantineFilePayload>(request.PayloadJson, out var payload) ||
                    payload is null ||
                    string.IsNullOrWhiteSpace(payload.FilePath) ||
                    string.IsNullOrWhiteSpace(payload.Reason))
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid IpcQuarantineFilePayload with FilePath and Reason is required.", now);
                }

                string fullPath;
                try
                {
                    fullPath = Path.GetFullPath(payload.FilePath);
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "Target file path is invalid.", now);
                }

                var policyFailure = await AuthorizePolicyActionOrFailAsync(
                    request.RequestId,
                    PolicyAction.Quarantine,
                    subjectPath: fullPath,
                    destinationPath: null,
                    clientContext,
                    nameof(IpcCommandType.QuarantineFile),
                    cancellationToken).ConfigureAwait(false);
                if (policyFailure is not null)
                {
                    return policyFailure;
                }

                if (!File.Exists(fullPath))
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "Target file to quarantine does not exist.", now);
                }

                try
                {
                    var item = await _quarantineService.QuarantineAsync(
                        new QuarantineRequest
                        {
                            FilePath = fullPath,
                            Reason = payload.Reason.Trim(),
                            DetectionEngine = string.IsNullOrWhiteSpace(payload.DetectionEngine) ? GuardianServiceConstants.ServiceName : payload.DetectionEngine.Trim(),
                            ThreatName = string.IsNullOrWhiteSpace(payload.ThreatName) ? null : payload.ThreatName.Trim()
                        },
                        cancellationToken).ConfigureAwait(false);

                    await UpdateThreatStatusByFilePathSafeAsync(
                        item.OriginalPath,
                        ThreatStatus.Quarantined,
                        cancellationToken).ConfigureAwait(false);

                    await AppendAuditSafeAsync(
                        new AuditEventDto(
                            EventId: Guid.NewGuid(),
                            TimestampUtc: _timeProvider.GetUtcNow(),
                            Category: "Quarantine",
                            Action: nameof(IpcCommandType.QuarantineFile),
                            Actor: clientContext.IdentityName,
                            Target: item.Id.ToString("N"),
                            Succeeded: true,
                            Details: $"Engine={item.DetectionEngine}"),
                        cancellationToken).ConfigureAwait(false);

                    return Success(request.RequestId, JsonSerializer.Serialize(item, JsonOptions), _timeProvider.GetUtcNow());
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or ArgumentException or InvalidOperationException)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, ex.Message, _timeProvider.GetUtcNow());
                }
            }

            case IpcCommandType.RestoreQuarantineItem:
            {
                var adminCheck = await AuthorizePolicyActionOrFailAsync(
                    request.RequestId,
                    PolicyAction.Restore,
                    subjectPath: null,
                    destinationPath: null,
                    clientContext,
                    nameof(IpcCommandType.RestoreQuarantineItem),
                    cancellationToken).ConfigureAwait(false);
                if (adminCheck is not null)
                {
                    return adminCheck;
                }

                if (_quarantineService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InternalError, "Quarantine service is not available.", now);
                }

                if (!TryDeserialize<IpcQuarantineItemIdPayload>(request.PayloadJson, out var payload) ||
                    payload is null ||
                    payload.ItemId == Guid.Empty)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid IpcQuarantineItemIdPayload with a non-empty ItemId is required.", now);
                }

                string? normalizedDestination = null;
                if (!string.IsNullOrWhiteSpace(payload.DestinationPath))
                {
                    try
                    {
                        normalizedDestination = Path.GetFullPath(payload.DestinationPath);
                    }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                    {
                        return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "Restore destination path is invalid.", now);
                    }

                    var destCheck = await AuthorizePolicyActionOrFailAsync(
                        request.RequestId,
                        PolicyAction.Restore,
                        subjectPath: null,
                        destinationPath: normalizedDestination,
                        clientContext,
                        nameof(IpcCommandType.RestoreQuarantineItem),
                        cancellationToken).ConfigureAwait(false);
                    if (destCheck is not null)
                    {
                        return destCheck;
                    }
                }

                try
                {
                    var restoredPath = await _quarantineService.RestoreAsync(payload.ItemId, normalizedDestination, cancellationToken).ConfigureAwait(false);

                    await UpdateThreatStatusByFilePathSafeAsync(
                        restoredPath,
                        ThreatStatus.Restored,
                        cancellationToken).ConfigureAwait(false);

                    await AppendAuditSafeAsync(
                        new AuditEventDto(
                            EventId: Guid.NewGuid(),
                            TimestampUtc: _timeProvider.GetUtcNow(),
                            Category: "Quarantine",
                            Action: nameof(IpcCommandType.RestoreQuarantineItem),
                            Actor: clientContext.IdentityName,
                            Target: payload.ItemId.ToString("N"),
                            Succeeded: true,
                            Details: "Quarantined item restored by administrator."),
                        cancellationToken).ConfigureAwait(false);

                    return Success(request.RequestId, JsonSerializer.Serialize(restoredPath, JsonOptions), _timeProvider.GetUtcNow());
                }
                catch (Exception ex) when (ex is KeyNotFoundException or FileNotFoundException or ArgumentException or InvalidOperationException)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, ex.Message, _timeProvider.GetUtcNow());
                }
            }

            case IpcCommandType.DeleteQuarantineItem:
            {
                var policyFailure = await AuthorizePolicyActionOrFailAsync(
                    request.RequestId,
                    PolicyAction.RemoveAfterConfirmation,
                    subjectPath: null,
                    destinationPath: null,
                    clientContext,
                    nameof(IpcCommandType.DeleteQuarantineItem),
                    cancellationToken).ConfigureAwait(false);
                if (policyFailure is not null)
                {
                    return policyFailure;
                }

                if (_quarantineService is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InternalError, "Quarantine service is not available.", now);
                }

                if (!TryDeserialize<IpcQuarantineItemIdPayload>(request.PayloadJson, out var payload) ||
                    payload is null ||
                    payload.ItemId == Guid.Empty)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid IpcQuarantineItemIdPayload with a non-empty ItemId is required.", now);
                }

                try
                {
                    string? originalPath = null;
                    if (_threatRepository is not null)
                    {
                        var existingItems = await _quarantineService.ListAsync(cancellationToken).ConfigureAwait(false);
                        originalPath = existingItems.FirstOrDefault(i => i.Id == payload.ItemId)?.OriginalPath;
                    }

                    await _quarantineService.DeleteAsync(payload.ItemId, cancellationToken).ConfigureAwait(false);

                    await UpdateThreatStatusByFilePathSafeAsync(
                        originalPath,
                        ThreatStatus.Resolved,
                        cancellationToken).ConfigureAwait(false);

                    await AppendAuditSafeAsync(
                        new AuditEventDto(
                            EventId: Guid.NewGuid(),
                            TimestampUtc: _timeProvider.GetUtcNow(),
                            Category: "Quarantine",
                            Action: nameof(IpcCommandType.DeleteQuarantineItem),
                            Actor: clientContext.IdentityName,
                            Target: payload.ItemId.ToString("N"),
                            Succeeded: true,
                            Details: "Quarantined item permanently deleted by administrator."),
                        cancellationToken).ConfigureAwait(false);

                    return Success(request.RequestId, JsonSerializer.Serialize(true, JsonOptions), _timeProvider.GetUtcNow());
                }
                catch (Exception ex) when (ex is KeyNotFoundException or FileNotFoundException or ArgumentException)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, ex.Message, _timeProvider.GetUtcNow());
                }
            }

            case IpcCommandType.AskAssistant:
            {
                if (_localAssistant is null)
                {
                    return Failure(request.RequestId, IpcErrorCode.InternalError, "Local AI assistant service is not available.", now);
                }

                if (!TryDeserialize<IpcAskAssistantPayload>(request.PayloadJson, out var payload) ||
                    payload is null ||
                    string.IsNullOrWhiteSpace(payload.Query) ||
                    payload.Query.Length > 4000)
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "A valid IpcAskAssistantPayload with a non-empty Query (<= 4000 chars) is required.", now);
                }

                IReadOnlyList<SecuritySignal> signals = [];
                if (payload.IncludeRecentSignals)
                {
                    var signalList = new List<SecuritySignal>();
                    var recentEvents = await _behaviorMonitor.GetRecentEventsAsync(20, cancellationToken).ConfigureAwait(false);
                    signalList.AddRange(recentEvents.Select(MapToSecuritySignal));

                    if (_threatRepository is not null)
                    {
                        try
                        {
                            var recentThreats = await _threatRepository
                                .QueryAsync(new ThreatQuery(Take: 5), cancellationToken)
                                .ConfigureAwait(false);
                            foreach (var threat in recentThreats.Items)
                            {
                                signalList.Add(new SecuritySignal
                                {
                                    SignalId = threat.ThreatId.ToString("N"),
                                    Source = SignalSource.File,
                                    Severity = threat.Verdict == ThreatVerdict.Malicious ? SignalSeverity.High : SignalSeverity.Medium,
                                    Category = $"Threat:{threat.Status}",
                                    EntityId = threat.FilePath ?? threat.DisplayName,
                                    Description = $"Menace '{threat.DisplayName}' ({threat.Status}) détectée sur '{threat.FilePath ?? "inconnu"}' (score {threat.RiskScore}/100).",
                                    TimestampUtc = threat.DetectedAtUtc.UtcDateTime
                                });
                            }
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            _logger.LogWarning(ex, "Failed to include persisted threats in assistant signal context.");
                        }
                    }

                    signals = signalList;
                }

                AssistantResponse answer;
                try
                {
                    answer = await _localAssistant.AskAssistantAsync(
                        new AssistantRequest
                        {
                            Query = payload.Query,
                            SessionId = payload.SessionId,
                            RecentSignals = signals
                        },
                        cancellationToken).ConfigureAwait(false);
                }
                catch (AssistantBackendUnavailableException ex)
                {
                    _logger.LogWarning(ex, "The configured local assistant model is unavailable.");
                    await AppendAuditSafeAsync(
                        new AuditEventDto(
                            EventId: Guid.NewGuid(),
                            TimestampUtc: _timeProvider.GetUtcNow(),
                            Category: "AI",
                            Action: nameof(IpcCommandType.AskAssistant),
                            Actor: clientContext.IdentityName,
                            Target: "assistant-model",
                            Succeeded: false,
                            Details: ex.Message),
                        cancellationToken).ConfigureAwait(false);
                    return Failure(request.RequestId, IpcErrorCode.InternalError, ex.Message, _timeProvider.GetUtcNow());
                }

                await AppendAuditSafeAsync(
                    new AuditEventDto(
                        EventId: Guid.NewGuid(),
                        TimestampUtc: _timeProvider.GetUtcNow(),
                        Category: "AI",
                        Action: nameof(IpcCommandType.AskAssistant),
                        Actor: clientContext.IdentityName,
                        Target: string.IsNullOrWhiteSpace(payload.SessionId) ? "default" : payload.SessionId,
                        Succeeded: true,
                        Details: $"SignalCount={signals.Count}"),
                    cancellationToken).ConfigureAwait(false);

                return Success(request.RequestId, JsonSerializer.Serialize(answer, JsonOptions), _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetThreats:
            {
                ThreatQuery query;
                if (string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    query = new ThreatQuery(Take: 100);
                }
                else if (TryDeserialize<ThreatQuery>(request.PayloadJson, out var parsed) && parsed is not null)
                {
                    query = parsed with
                    {
                        Skip = Math.Max(0, parsed.Skip),
                        Take = Math.Clamp(parsed.Take, 1, 200)
                    };
                }
                else
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "PayloadJson must be empty or a valid ThreatQuery object.", now);
                }

                if (_threatRepository is null)
                {
                    var emptyResult = new PagedResult<ThreatRecordDto>([], 0);
                    return Success(request.RequestId, JsonSerializer.Serialize(emptyResult, JsonOptions), now);
                }

                var result = await _threatRepository.QueryAsync(query, cancellationToken).ConfigureAwait(false);
                var payloadJson = SerializeWithinIpcBudget(
                    result.Items,
                    result.Items.Count,
                    slice => new PagedResult<ThreatRecordDto>(slice, result.TotalCount));

                return Success(request.RequestId, payloadJson, _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetAuditEvents:
            {
                EventQuery query;
                if (string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    query = new EventQuery(Take: 100);
                }
                else if (TryDeserialize<EventQuery>(request.PayloadJson, out var parsed) && parsed is not null)
                {
                    query = parsed with
                    {
                        Skip = Math.Max(0, parsed.Skip),
                        Take = Math.Clamp(parsed.Take, 1, 200)
                    };
                }
                else
                {
                    return Failure(request.RequestId, IpcErrorCode.InvalidRequest, "PayloadJson must be empty or a valid EventQuery object.", now);
                }

                if (_eventRepository is null)
                {
                    var emptyResult = new PagedResult<AuditEventDto>([], 0);
                    return Success(request.RequestId, JsonSerializer.Serialize(emptyResult, JsonOptions), now);
                }

                var result = await _eventRepository.QueryAuditEventsAsync(query, cancellationToken).ConfigureAwait(false);
                var payloadJson = SerializeWithinIpcBudget(
                    result.Items,
                    result.Items.Count,
                    slice => new PagedResult<AuditEventDto>(slice, result.TotalCount));

                return Success(request.RequestId, payloadJson, _timeProvider.GetUtcNow());
            }

            case IpcCommandType.GetPolicyStatus:
            {
                var snapshot = _policyEngine.GetStatus();
                return Success(request.RequestId, JsonSerializer.Serialize(snapshot, JsonOptions), _timeProvider.GetUtcNow());
            }

            default:
                return Failure(request.RequestId, IpcErrorCode.UnknownCommand, $"Unsupported command '{request.Command}'.", now);
        }
    }

    private string? ResolveQuarantineRoot() =>
        _privilegeInspector is not null
            ? QuarantineDirectoryResolver.ResolvePath(_privilegeInspector, _options.Value)
            : _options.Value.QuarantineDirectoryOverride;

    private async Task UpdateThreatStatusByFilePathSafeAsync(
        string? filePath,
        ThreatStatus newStatus,
        CancellationToken cancellationToken)
    {
        if (_threatRepository is null || string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        try
        {
            var normalizedTarget = Path.GetFullPath(filePath);
            var page = await _threatRepository.QueryAsync(new ThreatQuery(Take: 200), cancellationToken).ConfigureAwait(false);
            foreach (var threat in page.Items)
            {
                if (string.IsNullOrWhiteSpace(threat.FilePath) || threat.Status == newStatus)
                {
                    continue;
                }

                string normalizedEntry;
                try
                {
                    normalizedEntry = Path.GetFullPath(threat.FilePath);
                }
                catch
                {
                    normalizedEntry = threat.FilePath;
                }

                if (string.Equals(normalizedEntry, normalizedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    await _threatRepository.UpdateStatusAsync(threat.ThreatId, newStatus, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Failed to synchronize ThreatRepository status to {Status}.", newStatus);
        }
    }

    private async Task AppendAuditSafeAsync(AuditEventDto auditEvent, CancellationToken cancellationToken)
    {
        if (_eventRepository is null)
        {
            return;
        }

        try
        {
            await _eventRepository.AppendAuditEventAsync(auditEvent, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Failed to persist IPC audit event for action '{Action}'.", auditEvent.Action);
        }
    }

    private static SecuritySignal MapToSecuritySignal(SystemSecurityEventDto evt)
    {
        var source = evt.Category switch
        {
            SystemEventCategory.ProcessLifecycle or SystemEventCategory.InterProcessAccess => SignalSource.Process,
            SystemEventCategory.RegistryModification or SystemEventCategory.PersistenceChange => SignalSource.Registry,
            SystemEventCategory.FileBurstAnomaly or SystemEventCategory.UsbDeviceEvent => SignalSource.File,
            _ => SignalSource.System
        };

        var severity = evt.Severity switch
        {
            EventSeverity.Critical => SignalSeverity.Critical,
            EventSeverity.High => SignalSeverity.High,
            EventSeverity.Medium => SignalSeverity.Medium,
            EventSeverity.Low => SignalSeverity.Low,
            _ => SignalSeverity.Informational
        };

        return new SecuritySignal
        {
            SignalId = evt.EventId.ToString("N"),
            Source = source,
            Severity = severity,
            Category = evt.Category.ToString(),
            EntityId = evt.Target ?? evt.ProcessName ?? evt.Source,
            Description = evt.Summary,
            TimestampUtc = evt.TimestampUtc.UtcDateTime,
            Metadata = evt.Metadata
        };
    }

    private static SecuritySignal MapToSecuritySignal(NetworkEventDto evt)
    {
        var severity = evt.Severity switch
        {
            EventSeverity.Critical => SignalSeverity.Critical,
            EventSeverity.High => SignalSeverity.High,
            EventSeverity.Medium => SignalSeverity.Medium,
            EventSeverity.Low => SignalSeverity.Low,
            _ => SignalSeverity.Informational
        };
        var endpoint = evt.Connection?.RemoteAddress is { Length: > 0 } address
            ? $"{address}:{evt.Connection.RemotePort}"
            : evt.Dns?.QueryName ?? evt.EventId.ToString("N");
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in evt.Metadata)
        {
            metadata[pair.Key] = pair.Value;
        }

        metadata["RemoteEndpoint"] = endpoint;
        metadata["NetworkEventKind"] = evt.Kind.ToString();
        metadata["Reputation"] = evt.Reputation?.Verdict.ToString() ?? NetworkReputation.Unknown.ToString();

        return new SecuritySignal
        {
            SignalId = evt.EventId.ToString("N"),
            Source = SignalSource.Network,
            Severity = severity,
            Category = evt.Kind.ToString(),
            EntityId = endpoint,
            Description = evt.Summary,
            TimestampUtc = evt.TimestampUtc.UtcDateTime,
            Metadata = metadata
        };
    }

    private static IPolicyEngine CreateDefaultPolicyEngine(
        GuardianServiceOptions options,
        string? quarantineRoot,
        TimeProvider timeProvider)
    {
        var policyOptions = new PolicyEngineOptions
        {
            DefaultAutonomyLevel = options.PolicyAutonomyLevel,
            MaxAutomatedActionsPerWindow = options.PolicyMaxActionsPerMinute,
            CircuitBreakerActionBurstThreshold = options.PolicyCircuitBreakerThreshold,
            RequireAdminForRestoreAndDelete = options.RequireAdminForQuarantineRestoreAndDelete
        };
        if (!string.IsNullOrWhiteSpace(quarantineRoot))
        {
            policyOptions.AdditionalProtectedDirectories.Add(quarantineRoot);
        }

        return new GuardianPolicyEngine(policyOptions, timeProvider);
    }

    private async Task<IpcResponse?> AuthorizePolicyActionOrFailAsync(
        string requestId,
        PolicyAction action,
        string? subjectPath,
        string? destinationPath,
        IpcClientContext clientContext,
        string auditActionName,
        CancellationToken cancellationToken)
    {
        var decision = _policyEngine.EvaluateAction(new PolicyCommandEvaluationRequest
        {
            RequestedAction = action,
            SubjectPath = subjectPath,
            DestinationPath = destinationPath,
            ActorIdentity = clientContext.IdentityName,
            ActorIsAdministrator = clientContext.IsAdministrator,
            HasHumanConfirmation = true,
            HasIndependentEvidence = true
        });

        if (decision.IsAllowed)
        {
            return null;
        }

        _logger.LogWarning(
            "IPC policy denied {Command} ({RuleId}) for client {Identity} (PID {Pid}).",
            auditActionName,
            decision.AppliedRuleId,
            clientContext.IdentityName,
            clientContext.ClientProcessId);

        await AppendAuditSafeAsync(
            new AuditEventDto(
                EventId: Guid.NewGuid(),
                TimestampUtc: decision.DecidedAtUtc,
                Category: "Policy",
                Action: auditActionName,
                Actor: clientContext.IdentityName,
                Target: $"pid:{clientContext.ClientProcessId}",
                Succeeded: false,
                Details: $"{decision.AppliedRuleId}: {decision.Reason}"),
            cancellationToken).ConfigureAwait(false);

        return Failure(
            requestId,
            string.Equals(decision.AppliedRuleId, "POL-ADMIN-REQUIRED", StringComparison.Ordinal)
                ? IpcErrorCode.Unauthorized
                : IpcErrorCode.InvalidRequest,
            decision.Reason,
            decision.DecidedAtUtc);
    }

    private static bool TryDeserialize<T>(string? json, out T? value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            value = JsonSerializer.Deserialize<T>(json, JsonOptions);
            return value is not null;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private string SerializeWithinIpcBudget<T>(
        IReadOnlyList<T> items,
        int maxInitialItems,
        Func<IReadOnlyList<T>, object>? envelopeFactory = null)
    {
        var maxBudgetBytes = Math.Max(4096, _options.Value.IpcMaxMessageBytes - 2048);
        var limit = Math.Clamp(Math.Min(items.Count, maxInitialItems), 0, items.Count);

        while (limit > 0)
        {
            var slice = items.Take(limit).ToArray();
            object payloadObject = envelopeFactory is not null ? envelopeFactory(slice) : slice;
            var json = JsonSerializer.Serialize(payloadObject, JsonOptions);
            if (Encoding.UTF8.GetByteCount(json) <= maxBudgetBytes)
            {
                return json;
            }

            limit /= 2;
        }

        object emptyObject = envelopeFactory is not null ? envelopeFactory([]) : Array.Empty<T>();
        return JsonSerializer.Serialize(emptyObject, JsonOptions);
    }

    private static IpcResponse Success(string requestId, string? payloadJson, DateTimeOffset timestampUtc) =>
        new(
            ProtocolVersion: IpcProtocolConstants.ProtocolVersion,
            RequestId: requestId,
            Success: true,
            ErrorCode: IpcErrorCode.None,
            ErrorMessage: null,
            TimestampUtc: timestampUtc,
            PayloadJson: payloadJson);

    private static IpcResponse Failure(string requestId, IpcErrorCode errorCode, string errorMessage, DateTimeOffset timestampUtc) =>
        new(
            ProtocolVersion: IpcProtocolConstants.ProtocolVersion,
            RequestId: requestId,
            Success: false,
            ErrorCode: errorCode,
            ErrorMessage: errorMessage,
            TimestampUtc: timestampUtc,
            PayloadJson: null);
}
