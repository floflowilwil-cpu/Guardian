using Guardian.AI.Health;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Common;
using Guardian.Contracts.Health;
using Guardian.Service.Configuration;
using Guardian.Service.Watchdog;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Guardian.Service.AI;

/// <summary>
/// Travailleur hébergeant l'observabilité santé du sous-système <c>Guardian.AI</c>
/// et alimentant périodiquement l'agrégateur de santé et le watchdog.
/// </summary>
public sealed class GuardianAiHostWorker : BackgroundService, IMonitoredComponent
{
    private static readonly TimeSpan HealthCheckInterval = TimeSpan.FromSeconds(30);

    private readonly AiHealthService _aiHealthService;
    private readonly IGuardianHealthService _healthService;
    private readonly IOptions<GuardianServiceOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<GuardianAiHostWorker> _logger;
    private readonly SemaphoreSlim _checkGate = new(1, 1);

    private volatile bool _isHealthy;
    private DateTimeOffset? _lastHeartbeatUtc;
    private DateTimeOffset _lastDeepCheckUtc;
    private AiHealthStatus? _lastAiStatus;

    /// <summary>
    /// Initialise le travailleur hôte de santé <c>Guardian.AI</c>.
    /// </summary>
    /// <param name="aiHealthService">Service d'auto-test du sous-système IA.</param>
    /// <param name="healthService">Service central de santé Guardian.</param>
    /// <param name="options">Options validées du service.</param>
    /// <param name="timeProvider">Horloge injectée.</param>
    /// <param name="logger">Journaliseur structuré.</param>
    public GuardianAiHostWorker(
        AiHealthService aiHealthService,
        IGuardianHealthService healthService,
        IOptions<GuardianServiceOptions> options,
        TimeProvider timeProvider,
        ILogger<GuardianAiHostWorker> logger)
    {
        _aiHealthService = aiHealthService ?? throw new ArgumentNullException(nameof(aiHealthService));
        _healthService = healthService ?? throw new ArgumentNullException(nameof(healthService));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public string ComponentName => GuardianServiceConstants.AiComponentName;

    /// <inheritdoc />
    public bool IsHealthy => _isHealthy;

    /// <inheritdoc />
    public DateTimeOffset? LastHeartbeatUtc => _lastHeartbeatUtc;

    /// <inheritdoc />
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await EvaluateAndPublishAsync(cancellationToken).ConfigureAwait(false);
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
                if (now - _lastDeepCheckUtc >= HealthCheckInterval || _lastAiStatus is null)
                {
                    await EvaluateAndPublishAsync(stoppingToken).ConfigureAwait(false);
                }
                else
                {
                    _lastHeartbeatUtc = now;
                    await PublishSnapshotAsync(_lastAiStatus, now, isStopping: false, stoppingToken).ConfigureAwait(false);
                }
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

        await PublishSnapshotAsync(_lastAiStatus, now, isStopping: true, CancellationToken.None).ConfigureAwait(false);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public Task RestartAsync(CancellationToken cancellationToken = default)
    {
        _logger.LogWarning("Re-evaluating Guardian.AI health via watchdog request.");
        return EvaluateAndPublishAsync(cancellationToken);
    }

    /// <inheritdoc />
    public override void Dispose()
    {
        _checkGate.Dispose();
        base.Dispose();
    }

    private async Task EvaluateAndPublishAsync(CancellationToken cancellationToken)
    {
        await _checkGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            AiHealthStatus aiStatus;
            try
            {
                aiStatus = await _aiHealthService.CheckHealthAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Guardian.AI health check threw unexpectedly.");
                aiStatus = new AiHealthStatus
                {
                    State = EngineHealthState.Stopped,
                    ActiveModelVersion = "unknown",
                    ClassifierOperational = false,
                    AnomalyDetectorOperational = false,
                    AssistantOperational = false,
                    AverageInferenceLatencyMs = 0,
                    DegradedReason = "AI subsystem self-test failed unexpectedly."
                };
            }

            var now = _timeProvider.GetUtcNow();
            _lastAiStatus = aiStatus;
            _lastDeepCheckUtc = now;
            _lastHeartbeatUtc = now;
            _isHealthy = aiStatus.State != EngineHealthState.Stopped;

            await PublishSnapshotAsync(aiStatus, now, isStopping: false, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _checkGate.Release();
        }
    }

    private Task PublishSnapshotAsync(
        AiHealthStatus? aiStatus,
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
                    Summary: "Guardian.AI stopped cleanly.",
                    LastUpdatedUtc: now,
                    LastHeartbeatUtc: now,
                    Availability: FeatureAvailabilityStatus.Unavailable,
                    Reasons: ["Guardian.AI host worker stopped."]),
                cancellationToken);
        }

        if (aiStatus is null)
        {
            return _healthService.ReportComponentHealthAsync(
                new ComponentHealthReport(
                    ComponentName: ComponentName,
                    Status: GuardianHealthStatus.Unknown,
                    Summary: "Guardian.AI initializing.",
                    LastUpdatedUtc: now,
                    LastHeartbeatUtc: now,
                    Availability: FeatureAvailabilityStatus.Degraded,
                    Reasons: ["Guardian.AI self-test has not completed yet."]),
                cancellationToken);
        }

        var (status, availability) = aiStatus.State switch
        {
            EngineHealthState.Healthy => (GuardianHealthStatus.Healthy, FeatureAvailabilityStatus.Available),
            EngineHealthState.Degraded or EngineHealthState.OutOfDate => (GuardianHealthStatus.Degraded, FeatureAvailabilityStatus.Degraded),
            _ => (GuardianHealthStatus.Degraded, FeatureAvailabilityStatus.Unavailable)
        };

        var summary = status == GuardianHealthStatus.Healthy
            ? $"Guardian.AI active (model={aiStatus.ActiveModelVersion}, latency={aiStatus.AverageInferenceLatencyMs:F2}ms)."
            : $"Guardian.AI {aiStatus.State}: {aiStatus.DegradedReason ?? "subsystem degraded."}";

        IReadOnlyList<string> reasons = status == GuardianHealthStatus.Healthy
            ? []
            : [aiStatus.DegradedReason ?? $"AI engine reported state {aiStatus.State}."];

        return _healthService.ReportComponentHealthAsync(
            new ComponentHealthReport(
                ComponentName: ComponentName,
                Status: status,
                Summary: summary,
                LastUpdatedUtc: now,
                LastHeartbeatUtc: now,
                Availability: availability,
                Reasons: reasons),
            cancellationToken);
    }
}
