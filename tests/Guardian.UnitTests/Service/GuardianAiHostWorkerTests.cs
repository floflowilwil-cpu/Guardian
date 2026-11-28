using Guardian.AI.Anomaly;
using Guardian.AI.Assistant;
using Guardian.AI.Classification;
using Guardian.AI.Governance;
using Guardian.AI.Health;
using Guardian.AI.SecurityDefense;
using Guardian.Contracts.Common;
using Guardian.Contracts.Health;
using Guardian.Service.AI;
using Guardian.Service.Configuration;
using Guardian.Service.Health;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Guardian.UnitTests.Service;

public class GuardianAiHostWorkerTests
{
    [Fact]
    public async Task StartAndStopAsync_ShouldReportHealthyAiStatusWithHeartbeatAndStoppedOnShutdown()
    {
        var timeProvider = new TestTimeProvider();
        var options = Options.Create(new GuardianServiceOptions
        {
            HeartbeatIntervalSeconds = 5,
            HeartbeatStaleThresholdSeconds = 20,
            RequiredComponents = [GuardianServiceConstants.AiComponentName]
        });

        var healthService = new GuardianHealthService(options, timeProvider);
        var securityGuard = new AiSecurityGuard();
        var anomalyDetector = new IsolationForestAnomalyDetector();
        var classifier = new ThreatClassifier(anomalyDetector: anomalyDetector, securityGuard: securityGuard);
        var registry = new ModelRegistry(classifier);
        var assistant = new LocalAssistantService(securityGuard);
        var aiHealth = new AiHealthService(classifier, anomalyDetector, assistant, registry);

        using var worker = new GuardianAiHostWorker(
            aiHealth,
            healthService,
            options,
            timeProvider,
            NullLogger<GuardianAiHostWorker>.Instance);

        await worker.StartAsync(CancellationToken.None);

        Assert.True(worker.IsHealthy);
        Assert.NotNull(worker.LastHeartbeatUtc);

        var runningReport = await healthService.GetComponentHealthAsync(GuardianServiceConstants.AiComponentName);
        Assert.NotNull(runningReport);
        Assert.Equal(GuardianHealthStatus.Healthy, runningReport.Status);
        Assert.Equal(FeatureAvailabilityStatus.Available, runningReport.Availability);
        Assert.Contains("Guardian.AI active", runningReport.Summary, StringComparison.Ordinal);

        await worker.StopAsync(CancellationToken.None);

        Assert.False(worker.IsHealthy);
        var stoppedReport = await healthService.GetComponentHealthAsync(GuardianServiceConstants.AiComponentName);
        Assert.NotNull(stoppedReport);
        Assert.Equal(GuardianHealthStatus.Stopped, stoppedReport.Status);
    }
}
