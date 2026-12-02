using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Policy;
using Guardian.Policy;
using Guardian.UnitTests.Service;

namespace Guardian.UnitTests.Policy;

public class GuardianPolicyEngineTests
{
    [Fact]
    public void EvaluateThreat_ShouldRespectAutonomyLevels_L0_L1_L2_L3()
    {
        var engine = new GuardianPolicyEngine(new PolicyEngineOptions
        {
            DefaultAutonomyLevel = AutonomyLevel.L1,
            AutoQuarantineRiskThreshold = 85
        });

        var highThreat = new PolicyEvaluationRequest
        {
            Subject = "Trojan.Test",
            FilePath = @"C:\Users\alice\Downloads\sample.exe",
            RiskScore = 92,
            Verdict = ThreatVerdict.Malicious,
            HasSignatureMatch = true,
            HasIndependentCorroboration = true,
            IsReversibleAction = true,
            DetectionSources = ["Signature", "Heuristic"]
        };

        // L0 : observation uniquement
        var l0 = engine.EvaluateThreat(highThreat with { AutonomyLevelOverride = AutonomyLevel.L0 });
        Assert.Equal(PolicyAction.Warn, l0.DecidedAction);
        Assert.Equal("POL-L0-OBSERVE", l0.AppliedRuleId);
        Assert.NotEmpty(l0.Factors);

        // L1 (défaut) : confirmation utilisateur requise
        var l1 = engine.EvaluateThreat(highThreat);
        Assert.Equal(PolicyAction.RequireUserConfirmation, l1.DecidedAction);
        Assert.True(l1.RequiresHumanConfirmation);
        Assert.False(l1.IsAllowed);
        Assert.Equal("POL-L1-ASSISTED", l1.AppliedRuleId);

        // L2 : quarantaine automatique réversible d'une menace très fiable
        var l2 = engine.EvaluateThreat(highThreat with { AutonomyLevelOverride = AutonomyLevel.L2 });
        Assert.Equal(PolicyAction.Quarantine, l2.DecidedAction);
        Assert.True(l2.IsAllowed);
        Assert.Equal("POL-L2-AUTO-QUARANTINE", l2.AppliedRuleId);

        // L3 : autorise une remédiation bornée réversible et corroborée
        var l3 = engine.EvaluateThreat(highThreat with
        {
            AutonomyLevelOverride = AutonomyLevel.L3,
            RequestedAction = PolicyAction.TemporaryNetworkBlock
        });
        Assert.Equal(PolicyAction.TemporaryNetworkBlock, l3.DecidedAction);
        Assert.True(l3.IsAllowed);
        Assert.Equal("POL-L3-BOUNDED-ACTION", l3.AppliedRuleId);
    }

    [Fact]
    public void EvaluateThreat_ShouldNeverAutoRemediateCriticalSystemComponentOrRemoveAutomatically()
    {
        var engine = new GuardianPolicyEngine(new PolicyEngineOptions
        {
            DefaultAutonomyLevel = AutonomyLevel.L3
        });

        var critical = engine.EvaluateThreat(new PolicyEvaluationRequest
        {
            Subject = "csrss.exe",
            FilePath = @"C:\Windows\System32\csrss.exe",
            RiskScore = 95,
            Verdict = ThreatVerdict.Malicious,
            HasSignatureMatch = true,
            HasIndependentCorroboration = true,
            IsCriticalSystemComponent = true
        });

        Assert.Equal(PolicyAction.RequireUserConfirmation, critical.DecidedAction);
        Assert.False(critical.IsAllowed);
        Assert.True(critical.RequiresHumanConfirmation);
        Assert.Equal("POL-CRITICAL-SYSTEM-GUARD", critical.AppliedRuleId);

        var deleteAttempt = engine.EvaluateThreat(new PolicyEvaluationRequest
        {
            Subject = "drop.exe",
            FilePath = @"C:\temp\drop.exe",
            RiskScore = 95,
            Verdict = ThreatVerdict.Malicious,
            HasSignatureMatch = true,
            RequestedAction = PolicyAction.RemoveAfterConfirmation
        });

        Assert.Equal(PolicyAction.RequireUserConfirmation, deleteAttempt.DecidedAction);
        Assert.False(deleteAttempt.IsAllowed);
        Assert.Equal("POL-NO-AUTO-DELETE", deleteAttempt.AppliedRuleId);
    }

    [Fact]
    public void EvaluateThreat_ShouldEnforceRateLimitAndCircuitBreakerAndReset()
    {
        var time = new TestTimeProvider(new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero));
        var engine = new GuardianPolicyEngine(new PolicyEngineOptions
        {
            DefaultAutonomyLevel = AutonomyLevel.L2,
            RateLimitWindowSeconds = 60,
            MaxAutomatedActionsPerWindow = 2,
            CircuitBreakerActionBurstThreshold = 3
        }, time);

        var request = new PolicyEvaluationRequest
        {
            Subject = "Dropper.A",
            FilePath = @"C:\Users\alice\Downloads\dropper.exe",
            RiskScore = 90,
            Verdict = ThreatVerdict.Malicious,
            HasSignatureMatch = true
        };

        var d1 = engine.EvaluateThreat(request);
        var d2 = engine.EvaluateThreat(request);
        Assert.True(d1.IsAllowed);
        Assert.True(d2.IsAllowed);

        // 3e action dans la fenêtre : limite de fréquence atteinte (max=2)
        var d3 = engine.EvaluateThreat(request);
        Assert.False(d3.IsAllowed);
        Assert.True(d3.RateLimited);
        Assert.False(d3.CircuitBreakerTripped);
        Assert.Equal("POL-RATE-LIMIT", d3.AppliedRuleId);

        // Après expiration de la fenêtre, la capacité revient puis test du disjoncteur avec seuil égal au taux
        time.Advance(TimeSpan.FromSeconds(61));
        var afterWindow = engine.EvaluateThreat(request);
        Assert.True(afterWindow.IsAllowed);

        var strictBreakerEngine = new GuardianPolicyEngine(new PolicyEngineOptions
        {
            DefaultAutonomyLevel = AutonomyLevel.L2,
            RateLimitWindowSeconds = 60,
            MaxAutomatedActionsPerWindow = 5,
            CircuitBreakerActionBurstThreshold = 2
        }, time);

        Assert.True(strictBreakerEngine.EvaluateThreat(request).IsAllowed);
        Assert.True(strictBreakerEngine.EvaluateThreat(request).IsAllowed);
        var tripped = strictBreakerEngine.EvaluateThreat(request);
        Assert.False(tripped.IsAllowed);
        Assert.True(tripped.CircuitBreakerTripped);
        Assert.Equal("POL-CIRCUIT-BREAKER", tripped.AppliedRuleId);
        Assert.True(strictBreakerEngine.GetStatus().CircuitBreakerOpen);

        strictBreakerEngine.ResetCircuitBreaker();
        Assert.False(strictBreakerEngine.GetStatus().CircuitBreakerOpen);
        Assert.True(strictBreakerEngine.EvaluateThreat(request).IsAllowed);
    }
}
