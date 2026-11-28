using Guardian.Contracts.Common;
using Guardian.Contracts.Data;
using Guardian.Contracts.Health;
using Guardian.Contracts.Quarantine;
using Guardian.Service.Configuration;
using Guardian.Service.Watchdog;
using Guardian.Windows.Environment;
using Guardian.Windows.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Guardian.Service.Quarantine;

/// <summary>
/// Travailleur hébergeant le sous-système de quarantaine chiffrée : durcissement ACL du dossier,
/// purge périodique selon la rétention configurée et publication du heartbeat vers le watchdog.
/// </summary>
public sealed class GuardianQuarantineHostWorker : BackgroundService, IMonitoredComponent
{
    private static readonly TimeSpan RetentionSweepInterval = TimeSpan.FromMinutes(60);

    private readonly IQuarantineService _quarantineService;
    private readonly IWindowsPrivilegeInspector _privilegeInspector;
    private readonly IWindowsAclInspector _aclInspector;
    private readonly IGuardianHealthService _healthService;
    private readonly IOptions<GuardianServiceOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<GuardianQuarantineHostWorker> _logger;
    private readonly IEventRepository? _eventRepository;
    private readonly SemaphoreSlim _initGate = new(1, 1);

    private volatile bool _isHealthy;
    private volatile bool _aclRestrictive;
    private IReadOnlyList<string> _reasons = [];
    private DateTimeOffset? _lastHeartbeatUtc;
    private DateTimeOffset _lastRetentionSweepUtc;

    /// <summary>
    /// Initialise le travailleur hôte de la quarantaine Guardian.
    /// </summary>
    /// <param name="quarantineService">Service d'isolation chiffrée des menaces.</param>
    /// <param name="privilegeInspector">Inspecteur de chemins standards Windows.</param>
    /// <param name="aclInspector">Inspecteur et durcisseur d'ACL NTFS.</param>
    /// <param name="healthService">Service central de santé Guardian.</param>
    /// <param name="options">Options validées du service.</param>
    /// <param name="timeProvider">Horloge injectée.</param>
    /// <param name="logger">Journaliseur structuré.</param>
    /// <param name="eventRepository">Référentiel optionnel des événements d'audit.</param>
    public GuardianQuarantineHostWorker(
        IQuarantineService quarantineService,
        IWindowsPrivilegeInspector privilegeInspector,
        IWindowsAclInspector aclInspector,
        IGuardianHealthService healthService,
        IOptions<GuardianServiceOptions> options,
        TimeProvider timeProvider,
        ILogger<GuardianQuarantineHostWorker> logger,
        IEventRepository? eventRepository = null)
    {
        _quarantineService = quarantineService ?? throw new ArgumentNullException(nameof(quarantineService));
        _privilegeInspector = privilegeInspector ?? throw new ArgumentNullException(nameof(privilegeInspector));
        _aclInspector = aclInspector ?? throw new ArgumentNullException(nameof(aclInspector));
        _healthService = healthService ?? throw new ArgumentNullException(nameof(healthService));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _eventRepository = eventRepository;
    }

    /// <inheritdoc />
    public string ComponentName => GuardianServiceConstants.QuarantineComponentName;

    /// <inheritdoc />
    public bool IsHealthy => _isHealthy;

    /// <inheritdoc />
    public DateTimeOffset? LastHeartbeatUtc => _lastHeartbeatUtc;

    /// <inheritdoc />
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await InitializeAndSweepAsync(cancellationToken).ConfigureAwait(false);
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(1, _options.Value.HeartbeatIntervalSeconds));
        using var timer = new PeriodicTimer(interval, _timeProvider);

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                var now = _timeProvider.GetUtcNow();
                if (now - _lastRetentionSweepUtc >= RetentionSweepInterval)
                {
                    await PurgeExpiredItemsAsync(stoppingToken).ConfigureAwait(false);
                    _lastRetentionSweepUtc = now;
                }

                _lastHeartbeatUtc = now;
                await PublishHealthAsync(now, isStopping: false, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Arrêt propre demandé par l'hôte.
        }
    }

    /// <inheritdoc />
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _isHealthy = false;
        var now = _timeProvider.GetUtcNow();
        _lastHeartbeatUtc = now;

        await PublishHealthAsync(now, isStopping: true, CancellationToken.None).ConfigureAwait(false);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public Task RestartAsync(CancellationToken cancellationToken = default)
    {
        _logger.LogWarning("Re-initializing Guardian Quarantine host worker via watchdog request.");
        return InitializeAndSweepAsync(cancellationToken);
    }

    /// <summary>
    /// Supprime les éléments en quarantaine ayant dépassé la durée de rétention configurée
    /// (<see cref="GuardianServiceOptions.QuarantineRetentionDays"/>).
    /// </summary>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    /// <returns>Nombre d'éléments purgés.</returns>
    public async Task<int> PurgeExpiredItemsAsync(CancellationToken cancellationToken = default)
    {
        var retentionDays = Math.Clamp(_options.Value.QuarantineRetentionDays, 1, 3650);
        var now = _timeProvider.GetUtcNow();
        var cutoffUtc = now.UtcDateTime - TimeSpan.FromDays(retentionDays);
        var purged = 0;

        try
        {
            var items = await _quarantineService.ListAsync(cancellationToken).ConfigureAwait(false);
            foreach (var item in items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (item.QuarantinedAtUtc >= cutoffUtc)
                {
                    continue;
                }

                await _quarantineService.DeleteAsync(item.Id, cancellationToken).ConfigureAwait(false);
                purged++;

                if (_eventRepository is not null)
                {
                    await AppendAuditSafeAsync(
                        new AuditEventDto(
                            EventId: Guid.NewGuid(),
                            TimestampUtc: now,
                            Category: "Quarantine",
                            Action: "RetentionPurge",
                            Actor: ComponentName,
                            Target: item.Id.ToString("N"),
                            Succeeded: true,
                            Details: $"Expired quarantine entry deleted after {retentionDays} days retention."),
                        cancellationToken).ConfigureAwait(false);
                }
            }

            if (purged > 0)
            {
                _logger.LogInformation(
                    "Quarantine retention sweep purged {PurgedCount} expired item(s) older than {RetentionDays} day(s).",
                    purged,
                    retentionDays);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Quarantine retention purge encountered an error and will retry later.");
        }

        return purged;
    }

    /// <inheritdoc />
    public override void Dispose()
    {
        _initGate.Dispose();
        base.Dispose();
    }

    private async Task InitializeAndSweepAsync(CancellationToken cancellationToken)
    {
        await _initGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var quarantinePath = QuarantineDirectoryResolver.ResolvePath(_privilegeInspector, _options.Value);
            var (isRestrictive, reasons) = QuarantineDirectoryResolver.EnsureHardenedDirectory(
                quarantinePath,
                _aclInspector,
                _logger);

            var storeReady = true;
            var combinedReasons = reasons.ToList();
            if (_quarantineService is ResilientQuarantineService resilient &&
                !resilient.TryInitialize(out var initReason))
            {
                storeReady = false;
                if (!string.IsNullOrWhiteSpace(initReason))
                {
                    combinedReasons.Add(initReason);
                }
            }

            _aclRestrictive = isRestrictive && storeReady;
            _reasons = combinedReasons;
            _isHealthy = storeReady && (!OperatingSystem.IsWindows() || isRestrictive);

            if (storeReady)
            {
                await PurgeExpiredItemsAsync(cancellationToken).ConfigureAwait(false);
            }

            var now = _timeProvider.GetUtcNow();
            _lastRetentionSweepUtc = now;
            _lastHeartbeatUtc = now;

            await PublishHealthAsync(now, isStopping: false, cancellationToken).ConfigureAwait(false);

            _logger.LogInformation(
                "Guardian Quarantine initialized at '{Directory}' (StoreReady={StoreReady}, RestrictiveAcl={Restrictive}, RetentionDays={RetentionDays}).",
                quarantinePath,
                storeReady,
                _aclRestrictive,
                _options.Value.QuarantineRetentionDays);
        }
        finally
        {
            _initGate.Release();
        }
    }

    private Task PublishHealthAsync(
        DateTimeOffset now,
        bool isStopping,
        CancellationToken cancellationToken)
    {
        if (isStopping)
        {
            return _healthService.ReportComponentHealthAsync(
                new ComponentHealthReport(
                    ComponentName: ComponentName,
                    Status: GuardianHealthStatus.Stopped,
                    Summary: "Guardian Quarantine stopped cleanly.",
                    LastUpdatedUtc: now,
                    LastHeartbeatUtc: now,
                    Availability: FeatureAvailabilityStatus.Unavailable,
                    Reasons: ["Guardian Quarantine host worker stopped."]),
                cancellationToken);
        }

        var isWindows = OperatingSystem.IsWindows();
        var status = isWindows && _aclRestrictive
            ? GuardianHealthStatus.Healthy
            : GuardianHealthStatus.Degraded;

        var availability = isWindows && _aclRestrictive
            ? FeatureAvailabilityStatus.Available
            : isWindows
                ? FeatureAvailabilityStatus.Degraded
                : FeatureAvailabilityStatus.Unavailable;

        var summary = status == GuardianHealthStatus.Healthy
            ? $"Guardian Quarantine active (restrictive NTFS ACL verified, retention={_options.Value.QuarantineRetentionDays}d)."
            : "Guardian Quarantine running in degraded mode.";

        return _healthService.ReportComponentHealthAsync(
            new ComponentHealthReport(
                ComponentName: ComponentName,
                Status: status,
                Summary: summary,
                LastUpdatedUtc: now,
                LastHeartbeatUtc: now,
                Availability: availability,
                Reasons: status == GuardianHealthStatus.Healthy ? [] : _reasons),
            cancellationToken);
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
            _logger.LogWarning(ex, "Failed to persist quarantine retention audit event.");
        }
    }
}
