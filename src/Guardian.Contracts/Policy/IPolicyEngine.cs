namespace Guardian.Contracts.Policy;

/// <summary>
/// Contrat central de décision et de gouvernance des actions de sécurité Guardian (§4.4 / §10).
/// Toute remédiation et action privilégiée passe par ce moteur, séparant le score d'analyse de l'exécution.
/// </summary>
public interface IPolicyEngine
{
    /// <summary>Version active des règles de politique.</summary>
    string PolicyVersion { get; }

    /// <summary>Niveau d'autonomie par défaut appliqué aux évaluations de menaces.</summary>
    AutonomyLevel DefaultAutonomyLevel { get; }

    /// <summary>
    /// Évalue une détection ou menace et détermine l'action appropriée selon le niveau d'autonomie et les garde-fous.
    /// </summary>
    /// <param name="request">Contexte structuré de la menace détectée.</param>
    /// <returns>Décision explicable et traçable.</returns>
    PolicyDecision EvaluateThreat(PolicyEvaluationRequest request);

    /// <summary>
    /// Évalue une demande de commande typée (quarantaine, restauration, suppression, blocage) avant son exécution.
    /// </summary>
    /// <param name="request">Contexte d'autorisation et cible de l'action demandée.</param>
    /// <returns>Décision d'autorisation ou de refus motivée.</returns>
    PolicyDecision EvaluateAction(PolicyCommandEvaluationRequest request);

    /// <summary>
    /// Retourne l'instantané courant du moteur de politiques (taux d'actions, disjoncteur, compteurs).
    /// </summary>
    /// <returns>État instantané de gouvernance.</returns>
    PolicyStatusSnapshot GetStatus();

    /// <summary>
    /// Réarme manuellement le disjoncteur anti-emballement après vérification administrateur.
    /// </summary>
    void ResetCircuitBreaker();
}
