using Guardian.Contracts.Policy;

namespace Guardian.Policy;

/// <summary>
/// Options configurables régissant les seuils, garde-fous et limites de fréquence de <see cref="GuardianPolicyEngine"/>.
/// </summary>
public sealed class PolicyEngineOptions
{
    /// <summary>Version active des règles de politique.</summary>
    public string PolicyVersion { get; set; } = "1.0.0";

    /// <summary>Niveau d'autonomie appliqué par défaut (<see cref="AutonomyLevel.L1"/> par spécification §10.2).</summary>
    public AutonomyLevel DefaultAutonomyLevel { get; set; } = AutonomyLevel.L1;

    /// <summary>Score minimal (0–100) requis pour autoriser une remédiation automatique en L2/L3.</summary>
    public int AutoQuarantineRiskThreshold { get; set; } = 85;

    /// <summary>Score minimal (0–100) déclenchant un avertissement en mode observateur/assisté.</summary>
    public int WarnRiskThreshold { get; set; } = 40;

    /// <summary>Durée de la fenêtre glissante du limiteur de fréquence et du disjoncteur en secondes.</summary>
    public int RateLimitWindowSeconds { get; set; } = 60;

    /// <summary>Nombre maximal de remédiations automatiques autorisées par fenêtre glissante.</summary>
    public int MaxAutomatedActionsPerWindow { get; set; } = 10;

    /// <summary>Seuil d'actions dans la fenêtre ouvrant le disjoncteur anti-emballement.</summary>
    public int CircuitBreakerActionBurstThreshold { get; set; } = 15;

    /// <summary>Exige les privilèges administrateur pour restaurer ou supprimer définitivement un élément en quarantaine.</summary>
    public bool RequireAdminForRestoreAndDelete { get; set; } = true;

    /// <summary>Répertoires supplémentaires protégés contre la mise en quarantaine ou la restauration directe (ex. dossier de quarantaine).</summary>
    public List<string> AdditionalProtectedDirectories { get; set; } = [];
}
