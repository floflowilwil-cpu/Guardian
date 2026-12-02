namespace Guardian.Contracts.Policy;

/// <summary>
/// Niveau d'autonomie gouvernant les décisions automatiques du moteur de politiques (§10.2).
/// </summary>
public enum AutonomyLevel
{
    /// <summary>
    /// L0 — Observation : journalisation et alertes uniquement, aucune action corrective automatique.
    /// </summary>
    L0 = 0,

    /// <summary>
    /// L1 — Assisté (défaut) : recommandations et demande de confirmation humaine pour les actions sensibles.
    /// </summary>
    L1 = 1,

    /// <summary>
    /// L2 — Semi-autonome : quarantaine automatique d'une menace très fiable, non critique et réversible.
    /// </summary>
    L2 = 2,

    /// <summary>
    /// L3 — Autonomie bornée : L2 + remédiations explicitement listées, réversibles et corroborées.
    /// </summary>
    L3 = 3
}
