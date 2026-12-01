using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Ipc;
using Guardian.Contracts.Policy;
using Guardian.Contracts.Scanning;
using Guardian.Service.Configuration;
using Microsoft.Extensions.Logging;

namespace Guardian.Service.Scanning;

/// <summary>
/// Implémentation thread-safe de la coordination des analyses rapides, complètes (tout le disque) et personnalisées.
/// </summary>
public sealed class ScanExecutionCoordinator : IScanExecutionCoordinator, IDisposable
{
    private readonly IScanOrchestrator _scanOrchestrator;
    private readonly ILogger<ScanExecutionCoordinator> _logger;
    private readonly IThreatRepository? _threatRepository;
    private readonly IEventRepository? _eventRepository;
    private readonly TimeProvider _timeProvider;
    private readonly ServiceScanExclusionProvider? _exclusionProvider;
    private readonly IPolicyEngine? _policyEngine;
    private readonly object _gate = new();

    private bool _isRunning;
    private Guid? _activeScanId;
    private ScanScope? _activeScope;
    private int _percent;
    private string _currentPath = string.Empty;
    private int _filesProcessed;
    private int _totalFiles;
    private int _findingsCount;
    private string _statusMessage = "Idle";
    private ScanSummary? _lastCompletedSummary;
    private CancellationTokenSource? _activeCts;

    /// <summary>
    /// Initialise le coordinateur d'exécution de scan.
    /// </summary>
    /// <param name="scanOrchestrator">Orchestrateur de scan de fichiers.</param>
    /// <param name="logger">Journaliseur structuré.</param>
    /// <param name="threatRepository">Référentiel optionnel de persistance des menaces détectées.</param>
    /// <param name="eventRepository">Référentiel optionnel des événements d'audit.</param>
    /// <param name="timeProvider">Horloge injectée optionnelle.</param>
    /// <param name="exclusionProvider">Fournisseur d'exclusions auditées optionnel.</param>
    /// <param name="policyEngine">Moteur de politiques Guardian optionnel.</param>
    public ScanExecutionCoordinator(
        IScanOrchestrator scanOrchestrator,
        ILogger<ScanExecutionCoordinator> logger,
        IThreatRepository? threatRepository = null,
        IEventRepository? eventRepository = null,
        TimeProvider? timeProvider = null,
        ServiceScanExclusionProvider? exclusionProvider = null,
        IPolicyEngine? policyEngine = null)
    {
        _scanOrchestrator = scanOrchestrator ?? throw new ArgumentNullException(nameof(scanOrchestrator));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _threatRepository = threatRepository;
        _eventRepository = eventRepository;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _exclusionProvider = exclusionProvider;
        _policyEngine = policyEngine;
    }

    /// <inheritdoc />
    public Task<(bool Accepted, string Message, IpcScanStatusDto Status)> StartScanAsync(
        ScanScope scope,
        string? customPath,
        CancellationToken serviceStoppingToken = default) =>
        StartScanAsync(scope, customPath, excludedFolders: null, serviceStoppingToken);

    /// <inheritdoc />
    public Task<(bool Accepted, string Message, IpcScanStatusDto Status)> StartScanAsync(
        ScanScope scope,
        string? customPath,
        IReadOnlyList<string>? excludedFolders,
        CancellationToken serviceStoppingToken = default)
    {
        if (!Enum.IsDefined(scope))
        {
            return Task.FromResult((false, "Invalid scan scope.", GetStatus()));
        }

        string? normalizedCustomPath = null;
        if (scope == ScanScope.Custom)
        {
            if (string.IsNullOrWhiteSpace(customPath))
            {
                return Task.FromResult((false, "Custom path is required for Custom scan scope.", GetStatus()));
            }

            normalizedCustomPath = Path.GetFullPath(customPath);
            if (!File.Exists(normalizedCustomPath) && !Directory.Exists(normalizedCustomPath))
            {
                return Task.FromResult((false, "Custom scan target path does not exist.", GetStatus()));
            }
        }

        Guid scanId;
        CancellationTokenSource linkedCts;
        IpcScanStatusDto snapshot;

        lock (_gate)
        {
            if (_isRunning)
            {
                return Task.FromResult((false, "A scan is already running.", GetStatusUnsafe()));
            }

            _exclusionProvider?.SetExclusions(excludedFolders);

            scanId = Guid.NewGuid();
            linkedCts = CancellationTokenSource.CreateLinkedTokenSource(serviceStoppingToken);

            _isRunning = true;
            _activeScanId = scanId;
            _activeScope = scope;
            _percent = 0;
            _currentPath = string.Empty;
            _filesProcessed = 0;
            _totalFiles = 0;
            _findingsCount = 0;
            _statusMessage = $"Starting {scope} scan...";
            _activeCts = linkedCts;

            snapshot = GetStatusUnsafe();
        }

        _logger.LogInformation("Accepted {Scope} scan request {ScanId}.", scope, scanId);

        _ = Task.Run(async () => await ExecuteScanAsync(scanId, scope, normalizedCustomPath, linkedCts).ConfigureAwait(false), CancellationToken.None);

        return Task.FromResult((true, $"Started {scope} scan.", snapshot));
    }

    /// <inheritdoc />
    public IpcScanStatusDto GetStatus()
    {
        lock (_gate)
        {
            return GetStatusUnsafe();
        }
    }

    /// <inheritdoc />
    public bool CancelActiveScan()
    {
        lock (_gate)
        {
            if (!_isRunning || _activeCts is null)
            {
                return false;
            }

            _statusMessage = "Canceling scan...";
            _activeCts.Cancel();
            return true;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            _activeCts?.Cancel();
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    private async Task ExecuteScanAsync(
        Guid scanId,
        ScanScope scope,
        string? customPath,
        CancellationTokenSource linkedCts)
    {
        var progress = new SynchronousProgress<ScanProgressInfo>(info =>
        {
            lock (_gate)
            {
                if (_activeScanId != scanId)
                {
                    return;
                }

                _percent = Math.Clamp(info.Percent, 0, 100);
                _currentPath = info.CurrentPath;
                _filesProcessed = info.FilesProcessed;
                _totalFiles = info.FilesTotal;
                _findingsCount = info.ThreatsFound;
                _statusMessage = $"Scanning ({_filesProcessed}/{_totalFiles})...";
            }
        });

        try
        {
            var summary = await _scanOrchestrator.RunAsync(
                new ScanJobRequest { Scope = scope, CustomPath = customPath },
                progress,
                linkedCts.Token).ConfigureAwait(false);

            lock (_gate)
            {
                if (_activeScanId == scanId)
                {
                    var total = summary.FilesScanned + summary.FilesSkipped;
                    _isRunning = false;
                    _percent = 100;
                    _currentPath = string.Empty;
                    _filesProcessed = total;
                    _totalFiles = total;
                    _findingsCount = summary.Findings.Count;
                    _lastCompletedSummary = summary;
                    _statusMessage = $"Scan completed: {summary.FilesScanned} scanned, {summary.Findings.Count} finding(s).";
                }
            }

            _logger.LogInformation(
                "Completed {Scope} scan {ScanId}: {Scanned} scanned, {Skipped} skipped, {Findings} finding(s).",
                scope,
                scanId,
                summary.FilesScanned,
                summary.FilesSkipped,
                summary.Findings.Count);

            await PersistScanOutcomeAsync(scanId, scope, customPath, summary).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            lock (_gate)
            {
                if (_activeScanId == scanId)
                {
                    _isRunning = false;
                    _currentPath = string.Empty;
                    _statusMessage = "Scan canceled.";
                }
            }

            _logger.LogInformation("Scan {ScanId} was canceled.", scanId);
            await AppendScanAuditSafeAsync(scanId, scope, customPath, succeeded: false, "Scan canceled.").ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            lock (_gate)
            {
                if (_activeScanId == scanId)
                {
                    _isRunning = false;
                    _currentPath = string.Empty;
                    _statusMessage = $"Scan failed: {ex.Message}";
                }
            }

            _logger.LogError(ex, "Scan {ScanId} failed unexpectedly.", scanId);
            await AppendScanAuditSafeAsync(scanId, scope, customPath, succeeded: false, $"Scan failed: {ex.GetType().Name}.").ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_activeCts, linkedCts))
                {
                    _activeCts = null;
                }
            }

            linkedCts.Dispose();
        }
    }

    private IpcScanStatusDto GetStatusUnsafe()
    {
        return new IpcScanStatusDto(
            ActiveScanId: _activeScanId,
            IsRunning: _isRunning,
            Scope: _activeScope,
            Percent: _percent,
            CurrentPath: _currentPath,
            FilesProcessed: _filesProcessed,
            TotalFiles: _totalFiles,
            FindingsCount: _findingsCount,
            StatusMessage: _statusMessage,
            LastCompletedSummary: _lastCompletedSummary);
    }

    private async Task PersistScanOutcomeAsync(
        Guid scanId,
        ScanScope scope,
        string? customPath,
        ScanSummary summary)
    {
        if (_threatRepository is not null && summary.Findings.Count > 0)
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var finding in summary.Findings)
            {
                try
                {
                    var detectionSource = finding.Signature is not null
                        ? "Signature"
                        : finding.HeuristicFindings.Count > 0
                            ? "Heuristic"
                            : GuardianServiceConstants.ScannerComponentName;

                    var displayName = finding.Signature?.ThreatName
                        ?? Path.GetFileName(finding.FilePath);

                    var baselineScore = finding.Verdict == ThreatVerdict.Malicious ? 90 : 50;
                    var heuristicPoints = (int)Math.Round(Math.Clamp(finding.HeuristicScore, 0.0, 1.0) * 100.0);
                    var riskScore = Math.Clamp(Math.Max(baselineScore, heuristicPoints), 0, 100);

                    var evidence = finding.Reasons
                        .Select(reason => new ThreatEvidenceDto(
                            EvidenceId: Guid.NewGuid(),
                            ObservedAtUtc: new DateTimeOffset(DateTime.SpecifyKind(finding.ScannedAtUtc, DateTimeKind.Utc)),
                            Kind: detectionSource,
                            Description: reason,
                            Metadata: new Dictionary<string, string>
                            {
                                ["detectedFileType"] = finding.DetectedFileType ?? "Unknown"
                            }))
                        .ToList();

                    if (_policyEngine is not null)
                    {
                        var decision = _policyEngine.EvaluateThreat(new PolicyEvaluationRequest
                        {
                            Subject = string.IsNullOrWhiteSpace(displayName) ? "DetectedThreat" : displayName,
                            FilePath = finding.FilePath,
                            RiskScore = riskScore,
                            Verdict = finding.Verdict,
                            HasSignatureMatch = finding.Signature is not null,
                            HasIndependentCorroboration = finding.Signature is not null && finding.HeuristicFindings.Count > 0,
                            DetectionSources = [detectionSource]
                        });

                        evidence.Add(new ThreatEvidenceDto(
                            EvidenceId: decision.DecisionId,
                            ObservedAtUtc: decision.DecidedAtUtc,
                            Kind: "Policy",
                            Description: $"{decision.DecidedAction} ({decision.AppliedRuleId}): {decision.Reason}",
                            Metadata: new Dictionary<string, string>
                            {
                                ["policyVersion"] = decision.PolicyVersion,
                                ["autonomyLevel"] = decision.EffectiveAutonomyLevel.ToString(),
                                ["appliedRule"] = decision.AppliedRuleId
                            }));
                    }

                    var record = new ThreatRecordDto(
                        ThreatId: Guid.NewGuid(),
                        DetectedAtUtc: new DateTimeOffset(DateTime.SpecifyKind(finding.ScannedAtUtc, DateTimeKind.Utc)),
                        UpdatedAtUtc: now,
                        DisplayName: string.IsNullOrWhiteSpace(displayName) ? "DetectedThreat" : displayName,
                        Verdict: finding.Verdict,
                        RiskScore: riskScore,
                        Status: ThreatStatus.Detected,
                        DetectionSource: detectionSource,
                        FilePath: finding.FilePath,
                        Sha256: finding.Sha256,
                        Evidence: evidence);

                    await _threatRepository.UpsertAsync(record, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to persist scan finding for '{FilePath}'.", finding.FilePath);
                }
            }
        }

        await AppendScanAuditSafeAsync(
            scanId,
            scope,
            customPath,
            succeeded: true,
            $"Scan {scope} completed: {summary.FilesScanned} scanned, {summary.Findings.Count} finding(s), {summary.FilesExcluded} excluded (activeExclusions={summary.ActiveExclusions.Count}, rejectedExclusions={summary.RejectedExclusions.Count}).")
            .ConfigureAwait(false);
    }

    private async Task AppendScanAuditSafeAsync(
        Guid scanId,
        ScanScope scope,
        string? customPath,
        bool succeeded,
        string details)
    {
        if (_eventRepository is null)
        {
            return;
        }

        try
        {
            var auditEvent = new AuditEventDto(
                EventId: Guid.NewGuid(),
                TimestampUtc: _timeProvider.GetUtcNow(),
                Category: "Scan",
                Action: $"Scan{scope}",
                Actor: GuardianServiceConstants.ScannerComponentName,
                Target: string.IsNullOrWhiteSpace(customPath) ? scope.ToString() : customPath,
                Succeeded: succeeded,
                Details: $"{details} (ScanId={scanId:N})");

            await _eventRepository.AppendAuditEventAsync(auditEvent, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to persist scan audit event for {ScanId}.", scanId);
        }
    }

    private sealed class SynchronousProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }
}
