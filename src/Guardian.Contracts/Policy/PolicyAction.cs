namespace Guardian.Contracts.Policy;

/// <summary>
/// Liste blanche stricte des actions typées autorisées par le moteur de politiques Guardian (§10.1).
/// Aucune commande libre ni exécution arbitraire n'est autorisée.
/// </summary>
public enum PolicyAction
{
    /// <summary>
    /// Action non initialisée ou inconnue, systématiquement rejetée.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Autoriser l'entité ou l'opération sans restriction.
    /// </summary>
    Allow = 1,

    /// <summary>
    /// Maintenir une surveillance passive et journaliser les observations.
    /// </summary>
    Monitor = 2,

    /// <summary>
    /// Émettre un avertissement explicite vers l'utilisateur sans bloquer.
    /// </summary>
    Warn = 3,

    /// <summary>
    /// Exiger une confirmation humaine explicite avant toute remédiation.
    /// </summary>
    RequireUserConfirmation = 4,

    /// <summary>
    /// Bloquer l'exécution ou l'accès à la ressource suspecte.
    /// </summary>
    Block = 5,

    /// <summary>
    /// Isoler le fichier suspect de manière réversible dans la quarantaine chiffrée.
    /// </summary>
    Quarantine = 6,

    /// <summary>
    /// Appliquer un blocage réseau temporaire et réversible.
    /// </summary>
    TemporaryNetworkBlock = 7,

    /// <summary>
    /// Restaurer un élément depuis la quarantaine après validation administrateur.
    /// </summary>
    Restore = 8,

    /// <summary>
    /// Supprimer définitivement un élément uniquement après confirmation humaine explicite.
    /// </summary>
    RemoveAfterConfirmation = 9
}
