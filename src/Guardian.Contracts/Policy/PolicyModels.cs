using Guardian.Contracts.AI.Models;

namespace Guardian.Contracts.Policy;

/// <summary>
/// Demande d'évaluation d'une détection ou menace auprès du moteur de politiques Guardian.
/// </summary>
public sealed record PolicyEvaluationRequest
{
    /// <summary>Identifiant ou nom lisible de l'entité évaluée.</summary>
    public required string Subject { get; init; }

    /// <summary>Chemin du fichier associé, le cas échéant.</summary>
    public string? FilePath { get; init; }

    /// <summary>Score de risque normalisé (0 à 100).</summary>
    public int RiskScore { get; init; }

    /// <summary>Verdict issu du scanner ou de l'analyse IA.</summary>
    public ThreatVerdict Verdict { get; init; } = ThreatVerdict.Inconclusive;

    /// <summary>Indique si une signature vérifiée correspond au fichier.</summary>
    public bool HasSignatureMatch { get; init; }

    /// <summary>Indique si plusieurs signaux indépendants corroborent la menace.</summary>
    public bool HasIndependentCorroboration { get; init; }

    /// <summary>Indique si la cible appartient à un composant système critique protégé.</summary>
    public bool IsCriticalSystemComponent { get; init; }

    /// <summary>Indique si le binaire dispose d'une signature numérique de confiance valide.</summary>
    public bool IsSignedTrustedBinary { get; init; }

    /// <summary>Indique si l'action envisagée est réversible.</summary>
    public bool IsReversibleAction { get; init; } = true;

    /// <summary>Action candidate demandée (ex. blocage réseau temporaire en L3), le cas échéant.</summary>
    public PolicyAction? RequestedAction { get; init; }

    /// <summary>Indique si l'acteur appelant possède les privilèges administrateur.</summary>
    public bool ActorIsAdministrator { get; init; }

    /// <summary>Indique si l'utilisateur a confirmé explicitement l'opération.</summary>
    public bool HasHumanConfirmation { get; init; }

    /// <summary>Sources de détection impliquées (ex. Signature, Heuristique, IA, Comportement).</summary>
    public IReadOnlyList<string> DetectionSources { get; init; } = [];

    /// <summary>Niveau d'autonomie ciblé pour cette évaluation, sinon le niveau configuré par défaut.</summary>
    public AutonomyLevel? AutonomyLevelOverride { get; init; }
}

/// <summary>
/// Demande de validation d'une commande typée privilégiée (quarantaine, restauration, suppression, blocage).
/// </summary>
public sealed record PolicyCommandEvaluationRequest
{
    /// <summary>Action typée demandée.</summary>
    public required PolicyAction RequestedAction { get; init; }

    /// <summary>Chemin cible concerné par l'action, le cas échéant.</summary>
    public string? SubjectPath { get; init; }

    /// <summary>Chemin de destination lors d'une restauration, le cas échéant.</summary>
    public string? DestinationPath { get; init; }

    /// <summary>Identité du client ou composant émetteur.</summary>
    public required string ActorIdentity { get; init; }

    /// <summary>Indique si l'émetteur dispose de privilèges administrateur.</summary>
    public bool ActorIsAdministrator { get; init; }

    /// <summary>Indique si l'action résulte d'une confirmation humaine explicite.</summary>
    public bool HasHumanConfirmation { get; init; } = true;

    /// <summary>Indique si une preuve technique indépendante justifie l'action.</summary>
    public bool HasIndependentEvidence { get; init; } = true;

    /// <summary>Indique si la demande émane directement de l'assistant conversationnel IA (auquel toute exécution directe est interdite).</summary>
    public bool IsOriginatingFromAiAssistant { get; init; }
}

/// <summary>
/// Décision explicable rendue par <see cref="IPolicyEngine"/>.
/// </summary>
public sealed record PolicyDecision
{
    /// <summary>Identifiant unique de la décision rendue.</summary>
    public required Guid DecisionId { get; init; }

    /// <summary>Horodatage UTC de la décision.</summary>
    public required DateTimeOffset DecidedAtUtc { get; init; }

    /// <summary>Version de la politique appliquée.</summary>
    public required string PolicyVersion { get; init; }

    /// <summary>Niveau d'autonomie appliqué lors de la décision.</summary>
    public required AutonomyLevel EffectiveAutonomyLevel { get; init; }

    /// <summary>Action initialement demandée, le cas échéant.</summary>
    public PolicyAction? RequestedAction { get; init; }

    /// <summary>Action décidée conformément aux garde-fous.</summary>
    public required PolicyAction DecidedAction { get; init; }

    /// <summary>Indique si l'action demandée est autorisée à s'exécuter immédiatement.</summary>
    public required bool IsAllowed { get; init; }

    /// <summary>Indique si une confirmation humaine explicite est requise.</summary>
    public required bool RequiresHumanConfirmation { get; init; }

    /// <summary>Indique si les privilèges administrateur sont requis.</summary>
    public required bool RequiresAdministrator { get; init; }

    /// <summary>Indique si le disjoncteur anti-boucle de remédiation s'est déclenché.</summary>
    public required bool CircuitBreakerTripped { get; init; }

    /// <summary>Indique si la décision a été restreinte par la limite de fréquence.</summary>
    public required bool RateLimited { get; init; }

    /// <summary>Identifiant canonique de la règle appliquée.</summary>
    public required string AppliedRuleId { get; init; }

    /// <summary>Explication lisible justifiant la décision.</summary>
    public required string Reason { get; init; }

    /// <summary>Facteurs détaillés retenus dans la décision.</summary>
    public IReadOnlyList<string> Factors { get; init; } = [];
}

/// <summary>
/// Instantané d'état opérationnel du moteur de politiques (compteurs, limitation de fréquence et disjoncteur).
/// </summary>
/// <param name="PolicyVersion">Version active de la politique.</param>
/// <param name="DefaultAutonomyLevel">Niveau d'autonomie configuré par défaut.</param>
/// <param name="TotalEvaluations">Nombre total d'évaluations traitées.</param>
/// <param name="DeniedCount">Nombre de demandes refusées.</param>
/// <param name="RateLimitedCount">Nombre d'actions automatiques freinées par limite de fréquence ou disjoncteur.</param>
/// <param name="CircuitBreakerOpen">Indique si le disjoncteur est actuellement ouvert.</param>
/// <param name="ActionsInCurrentWindow">Nombre d'actions automatiques comptabilisées dans la fenêtre glissante courante.</param>
/// <param name="MaxActionsPerWindow">Plafond configuré par fenêtre glissante.</param>
/// <param name="WindowSeconds">Durée de la fenêtre glissante en secondes.</param>
public sealed record PolicyStatusSnapshot(
    string PolicyVersion,
    AutonomyLevel DefaultAutonomyLevel,
    long TotalEvaluations,
    long DeniedCount,
    long RateLimitedCount,
    bool CircuitBreakerOpen,
    int ActionsInCurrentWindow,
    int MaxActionsPerWindow,
    int WindowSeconds);
