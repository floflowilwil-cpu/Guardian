using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Policy;

namespace Guardian.Policy;

/// <summary>
/// Implémentation thread-safe de <see cref="IPolicyEngine"/> gouvernant les décisions automatiques (L0–L3)
/// et les commandes privilégiées avec liste blanche, limite de fréquence, disjoncteur et explication traçable (§10).
/// </summary>
public sealed class GuardianPolicyEngine : IPolicyEngine
{
    private readonly PolicyEngineOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private readonly Queue<DateTimeOffset> _automatedActionTimestamps = new();

    private long _totalEvaluations;
    private long _deniedCount;
    private long _rateLimitedCount;
    private bool _circuitBreakerOpen;

    /// <summary>
    /// Initialise le moteur de politiques Guardian.
    /// </summary>
    /// <param name="options">Options de politique (valeurs par défaut sécurisées si omises).</param>
    /// <param name="timeProvider">Horloge injectée pour la fenêtre glissante du limiteur et disjoncteur.</param>
    public GuardianPolicyEngine(PolicyEngineOptions? options = null, TimeProvider? timeProvider = null)
    {
        _options = options ?? new PolicyEngineOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string PolicyVersion => _options.PolicyVersion;

    /// <inheritdoc />
    public AutonomyLevel DefaultAutonomyLevel => _options.DefaultAutonomyLevel;

    /// <inheritdoc />
    public PolicyDecision EvaluateThreat(PolicyEvaluationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var level = request.AutonomyLevelOverride is { } overrideLevel && Enum.IsDefined(overrideLevel)
            ? overrideLevel
            : _options.DefaultAutonomyLevel;

        var risk = Math.Clamp(request.RiskScore, 0, 100);
        var isProtectedPath = ProtectedPathGuard.IsProtectedSystemOrGuardianPath(
            request.FilePath,
            _options.AdditionalProtectedDirectories);
        var isCriticalTarget = request.IsCriticalSystemComponent || isProtectedPath;

        var factors = BuildThreatFactors(request, risk, isCriticalTarget);

        if (request.RequestedAction == PolicyAction.RemoveAfterConfirmation)
        {
            return RecordDecision(
                level,
                request.RequestedAction,
                PolicyAction.RequireUserConfirmation,
                isAllowed: false,
                requiresConfirmation: true,
                requiresAdmin: true,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-NO-AUTO-DELETE",
                reason: "Irreversible removal can never be triggered automatically; explicit human confirmation is required.",
                factors);
        }

        if (risk < 20 && request.Verdict == ThreatVerdict.Clean)
        {
            return RecordDecision(
                level,
                request.RequestedAction,
                PolicyAction.Allow,
                isAllowed: true,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-CLEAN-ALLOW",
                reason: "Entity classified clean with low risk score.",
                factors);
        }

        if (isCriticalTarget)
        {
            return RecordDecision(
                level,
                request.RequestedAction,
                PolicyAction.RequireUserConfirmation,
                isAllowed: false,
                requiresConfirmation: true,
                requiresAdmin: true,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-CRITICAL-SYSTEM-GUARD",
                reason: "Protected operating system or Guardian components require human confirmation and independent proof before any action.",
                factors);
        }

        if (level == AutonomyLevel.L0)
        {
            var l0Action = risk < _options.WarnRiskThreshold && request.Verdict != ThreatVerdict.Malicious
                ? PolicyAction.Monitor
                : PolicyAction.Warn;

            return RecordDecision(
                level,
                request.RequestedAction,
                l0Action,
                isAllowed: true,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-L0-OBSERVE",
                reason: "L0 observation mode logs and alerts without automated remediation.",
                factors);
        }

        if (level >= AutonomyLevel.L3 &&
            request.RequestedAction is PolicyAction.TemporaryNetworkBlock or PolicyAction.Block &&
            risk >= _options.AutoQuarantineRiskThreshold &&
            request.HasIndependentCorroboration &&
            request.IsReversibleAction)
        {
            return RecordAutomatedRemediation(
                level,
                request.RequestedAction,
                request.RequestedAction.Value,
                "POL-L3-BOUNDED-ACTION",
                "L3 bounded autonomy authorized reversible corroborated remediation.",
                factors);
        }

        if (level >= AutonomyLevel.L2 &&
            request.Verdict == ThreatVerdict.Malicious &&
            risk >= _options.AutoQuarantineRiskThreshold &&
            (request.HasSignatureMatch || request.HasIndependentCorroboration) &&
            !request.IsSignedTrustedBinary &&
            request.IsReversibleAction)
        {
            return RecordAutomatedRemediation(
                level,
                request.RequestedAction,
                PolicyAction.Quarantine,
                "POL-L2-AUTO-QUARANTINE",
                "L2/L3 automated reversible quarantine authorized for high-confidence malicious detection.",
                factors);
        }

        if (risk < _options.WarnRiskThreshold && request.Verdict != ThreatVerdict.Malicious)
        {
            return RecordDecision(
                level,
                request.RequestedAction,
                PolicyAction.Monitor,
                isAllowed: true,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-L1-MONITOR",
                reason: "Low suspicion score remains under passive monitoring.",
                factors);
        }

        if (risk < 70 && request.Verdict != ThreatVerdict.Malicious)
        {
            return RecordDecision(
                level,
                request.RequestedAction,
                PolicyAction.Warn,
                isAllowed: true,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-L1-WARN",
                reason: "Moderate risk signal surfaced as a user warning without altering files.",
                factors);
        }

        return RecordDecision(
            level,
            request.RequestedAction,
            PolicyAction.RequireUserConfirmation,
            isAllowed: false,
            requiresConfirmation: true,
            requiresAdmin: false,
            circuitBreakerTripped: false,
            rateLimited: false,
            ruleId: "POL-L1-ASSISTED",
            reason: "Current autonomy level or confidence criteria require explicit user confirmation before remediation.",
            factors);
    }

    /// <inheritdoc />
    public PolicyDecision EvaluateAction(PolicyCommandEvaluationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var factors = new List<string>
        {
            $"RequestedAction={request.RequestedAction}",
            $"Actor={request.ActorIdentity}",
            $"IsAdmin={request.ActorIsAdministrator}",
            $"HumanConfirmation={request.HasHumanConfirmation}",
            $"FromAiAssistant={request.IsOriginatingFromAiAssistant}"
        };

        if (!Enum.IsDefined(request.RequestedAction) || request.RequestedAction == PolicyAction.Unknown)
        {
            return RecordDecision(
                _options.DefaultAutonomyLevel,
                request.RequestedAction,
                PolicyAction.Unknown,
                isAllowed: false,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-INVALID-ACTION",
                reason: "Requested action is unknown or outside the typed Guardian whitelist.",
                factors);
        }

        var isMutatingAction = request.RequestedAction is PolicyAction.Block
            or PolicyAction.Quarantine
            or PolicyAction.TemporaryNetworkBlock
            or PolicyAction.Restore
            or PolicyAction.RemoveAfterConfirmation;

        if (request.IsOriginatingFromAiAssistant && isMutatingAction)
        {
            return RecordDecision(
                _options.DefaultAutonomyLevel,
                request.RequestedAction,
                PolicyAction.RequireUserConfirmation,
                isAllowed: false,
                requiresConfirmation: true,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-AI-NO-DIRECT-ACTION",
                reason: "The local AI assistant cannot execute privileged or mutating actions directly.",
                factors);
        }

        if (request.RequestedAction is PolicyAction.Quarantine
            or PolicyAction.Block
            or PolicyAction.Restore
            or PolicyAction.RemoveAfterConfirmation)
        {
            var subjectProtected = ProtectedPathGuard.IsProtectedSystemOrGuardianPath(
                request.SubjectPath,
                _options.AdditionalProtectedDirectories);
            var destinationProtected = ProtectedPathGuard.IsProtectedSystemOrGuardianPath(
                request.DestinationPath,
                _options.AdditionalProtectedDirectories);

            if (subjectProtected || destinationProtected)
            {
                factors.Add("ProtectedPathViolation=True");
                return RecordDecision(
                    _options.DefaultAutonomyLevel,
                    request.RequestedAction,
                    PolicyAction.RequireUserConfirmation,
                    isAllowed: false,
                    requiresConfirmation: true,
                    requiresAdmin: false,
                    circuitBreakerTripped: false,
                    rateLimited: false,
                    ruleId: "POL-PROTECTED-SYSTEM-PATH",
                    reason: "Target or destination lies inside protected operating system, Windows Defender, or Guardian directories.",
                    factors);
            }
        }

        if (request.RequestedAction is PolicyAction.Restore or PolicyAction.RemoveAfterConfirmation &&
            _options.RequireAdminForRestoreAndDelete &&
            !request.ActorIsAdministrator)
        {
            return RecordDecision(
                _options.DefaultAutonomyLevel,
                request.RequestedAction,
                PolicyAction.RequireUserConfirmation,
                isAllowed: false,
                requiresConfirmation: true,
                requiresAdmin: true,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-ADMIN-REQUIRED",
                reason: "Administrator privileges are required to restore or permanently delete quarantined items.",
                factors);
        }

        if (request.RequestedAction == PolicyAction.RemoveAfterConfirmation && !request.HasHumanConfirmation)
        {
            return RecordDecision(
                _options.DefaultAutonomyLevel,
                request.RequestedAction,
                PolicyAction.RequireUserConfirmation,
                isAllowed: false,
                requiresConfirmation: true,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: "POL-CONFIRMATION-REQUIRED",
                reason: "Permanent removal requires explicit human confirmation.",
                factors);
        }

        return RecordDecision(
            _options.DefaultAutonomyLevel,
            request.RequestedAction,
            request.RequestedAction,
            isAllowed: true,
            requiresConfirmation: false,
            requiresAdmin: false,
            circuitBreakerTripped: false,
            rateLimited: false,
            ruleId: "POL-ACTION-ALLOW",
            reason: $"Action '{request.RequestedAction}' authorized by Guardian policy.",
            factors);
    }

    /// <inheritdoc />
    public PolicyStatusSnapshot GetStatus()
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            PruneWindowUnsafe(now);
            return new PolicyStatusSnapshot(
                PolicyVersion: _options.PolicyVersion,
                DefaultAutonomyLevel: _options.DefaultAutonomyLevel,
                TotalEvaluations: _totalEvaluations,
                DeniedCount: _deniedCount,
                RateLimitedCount: _rateLimitedCount,
                CircuitBreakerOpen: _circuitBreakerOpen,
                ActionsInCurrentWindow: _automatedActionTimestamps.Count,
                MaxActionsPerWindow: Math.Max(1, _options.MaxAutomatedActionsPerWindow),
                WindowSeconds: Math.Max(1, _options.RateLimitWindowSeconds));
        }
    }

    /// <inheritdoc />
    public void ResetCircuitBreaker()
    {
        lock (_gate)
        {
            _circuitBreakerOpen = false;
            _automatedActionTimestamps.Clear();
        }
    }

    private PolicyDecision RecordAutomatedRemediation(
        AutonomyLevel level,
        PolicyAction? requestedAction,
        PolicyAction nominalAction,
        string nominalRuleId,
        string nominalReason,
        IReadOnlyList<string> factors)
    {
        var now = _timeProvider.GetUtcNow();

        lock (_gate)
        {
            PruneWindowUnsafe(now);
            _totalEvaluations++;

            var burstLimit = Math.Max(1, _options.CircuitBreakerActionBurstThreshold);
            var rateLimit = Math.Max(1, _options.MaxAutomatedActionsPerWindow);

            if (_circuitBreakerOpen || _automatedActionTimestamps.Count >= burstLimit)
            {
                _circuitBreakerOpen = true;
                _deniedCount++;
                _rateLimitedCount++;

                return CreateDecision(
                    now,
                    level,
                    requestedAction,
                    PolicyAction.RequireUserConfirmation,
                    isAllowed: false,
                    requiresConfirmation: true,
                    requiresAdmin: true,
                    circuitBreakerTripped: true,
                    rateLimited: true,
                    ruleId: "POL-CIRCUIT-BREAKER",
                    reason: "Policy circuit breaker is open due to excessive automated remediation attempts; administrator reset or user confirmation is required.",
                    factors);
            }

            if (_automatedActionTimestamps.Count >= rateLimit)
            {
                _deniedCount++;
                _rateLimitedCount++;

                return CreateDecision(
                    now,
                    level,
                    requestedAction,
                    PolicyAction.RequireUserConfirmation,
                    isAllowed: false,
                    requiresConfirmation: true,
                    requiresAdmin: false,
                    circuitBreakerTripped: false,
                    rateLimited: true,
                    ruleId: "POL-RATE-LIMIT",
                    reason: $"Automated remediation rate limit ({rateLimit} actions / {_options.RateLimitWindowSeconds}s) reached.",
                    factors);
            }

            _automatedActionTimestamps.Enqueue(now);

            return CreateDecision(
                now,
                level,
                requestedAction,
                nominalAction,
                isAllowed: true,
                requiresConfirmation: false,
                requiresAdmin: false,
                circuitBreakerTripped: false,
                rateLimited: false,
                ruleId: nominalRuleId,
                reason: nominalReason,
                factors);
        }
    }

    private PolicyDecision RecordDecision(
        AutonomyLevel level,
        PolicyAction? requestedAction,
        PolicyAction decidedAction,
        bool isAllowed,
        bool requiresConfirmation,
        bool requiresAdmin,
        bool circuitBreakerTripped,
        bool rateLimited,
        string ruleId,
        string reason,
        IReadOnlyList<string> factors)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_gate)
        {
            _totalEvaluations++;
            if (!isAllowed)
            {
                _deniedCount++;
            }
        }

        return CreateDecision(
            now,
            level,
            requestedAction,
            decidedAction,
            isAllowed,
            requiresConfirmation,
            requiresAdmin,
            circuitBreakerTripped,
            rateLimited,
            ruleId,
            reason,
            factors);
    }

    private PolicyDecision CreateDecision(
        DateTimeOffset timestampUtc,
        AutonomyLevel level,
        PolicyAction? requestedAction,
        PolicyAction decidedAction,
        bool isAllowed,
        bool requiresConfirmation,
        bool requiresAdmin,
        bool circuitBreakerTripped,
        bool rateLimited,
        string ruleId,
        string reason,
        IReadOnlyList<string> factors) => new()
        {
            DecisionId = Guid.NewGuid(),
            DecidedAtUtc = timestampUtc,
            PolicyVersion = _options.PolicyVersion,
            EffectiveAutonomyLevel = level,
            RequestedAction = requestedAction,
            DecidedAction = decidedAction,
            IsAllowed = isAllowed,
            RequiresHumanConfirmation = requiresConfirmation,
            RequiresAdministrator = requiresAdmin,
            CircuitBreakerTripped = circuitBreakerTripped,
            RateLimited = rateLimited,
            AppliedRuleId = ruleId,
            Reason = reason,
            Factors = factors
        };

    private void PruneWindowUnsafe(DateTimeOffset now)
    {
        var window = TimeSpan.FromSeconds(Math.Max(1, _options.RateLimitWindowSeconds));
        while (_automatedActionTimestamps.Count > 0 && now - _automatedActionTimestamps.Peek() >= window)
        {
            _automatedActionTimestamps.Dequeue();
        }
    }

    private static List<string> BuildThreatFactors(
        PolicyEvaluationRequest request,
        int normalizedRisk,
        bool isCriticalTarget)
    {
        var list = new List<string>
        {
            $"Subject={request.Subject}",
            $"Verdict={request.Verdict}",
            $"RiskScore={normalizedRisk}",
            $"SignatureMatch={request.HasSignatureMatch}",
            $"Corroborated={request.HasIndependentCorroboration}",
            $"CriticalTarget={isCriticalTarget}",
            $"SignedTrusted={request.IsSignedTrustedBinary}",
            $"Reversible={request.IsReversibleAction}"
        };

        if (request.DetectionSources.Count > 0)
        {
            list.Add($"Sources={string.Join(",", request.DetectionSources)}");
        }

        return list;
    }
}
