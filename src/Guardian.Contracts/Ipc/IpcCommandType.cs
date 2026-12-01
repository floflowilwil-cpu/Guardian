namespace Guardian.Contracts.Ipc;

/// <summary>
/// Liste blanche stricte des commandes typées acceptées par le serveur IPC du service Guardian.
/// </summary>
/// <remarks>
/// Aucune commande shell générique ni exécution arbitraire n'est autorisée.
/// </remarks>
public enum IpcCommandType
{
    /// <summary>
    /// Commande non initialisée ou invalide, systématiquement rejetée.
    /// </summary>
    Unknown = 0,

    /// <summary>
    /// Vérification rapide de disponibilité du serveur IPC.
    /// </summary>
    Ping = 1,

    /// <summary>
    /// Récupère l'instantané global de santé du service et de ses composants.
    /// </summary>
    GetHealth = 2,

    /// <summary>
    /// Récupère l'état de santé d'un composant ciblé par son nom canonique.
    /// </summary>
    GetComponentHealth = 3,

    /// <summary>
    /// Récupère l'instantané courant du watchdog et de ses disjoncteurs.
    /// </summary>
    GetWatchdogStatus = 4,

    /// <summary>
    /// Récupère la posture de sécurité native Windows observée en lecture seule.
    /// </summary>
    GetSecurityPosture = 5,

    /// <summary>
    /// Récupère l'inventaire des processus actifs en lecture seule.
    /// </summary>
    GetProcesses = 6,

    /// <summary>
    /// Récupère l'inventaire des services Windows en lecture seule.
    /// </summary>
    GetServices = 7,

    /// <summary>
    /// Récupère les entrées de démarrage et persistance observables.
    /// </summary>
    GetStartupEntries = 8,

    /// <summary>
    /// Déclenche une vérification à la demande de l'auto-intégrité du service.
    /// </summary>
    RequestSelfIntegrityCheck = 9,

    /// <summary>
    /// Démarre une analyse antivirus (rapide, complète sur tout le disque ou personnalisée).
    /// </summary>
    StartScan = 10,

    /// <summary>
    /// Récupère la progression en cours et le dernier bilan d'analyse.
    /// </summary>
    GetScanStatus = 11,

    /// <summary>
    /// Demande l'annulation propre de l'analyse en cours.
    /// </summary>
    CancelScan = 12,

    /// <summary>
    /// Récupère les événements comportementaux et système récents collectés par le service.
    /// </summary>
    GetRecentSystemEvents = 13,

    /// <summary>
    /// Exécute une inspection défensive des métadonnées mémoire sans lecture de contenu privé.
    /// </summary>
    RunMemoryAnalysis = 14,

    /// <summary>
    /// Liste les éléments actuellement isolés dans la quarantaine chiffrée.
    /// </summary>
    ListQuarantine = 15,

    /// <summary>
    /// Isole un fichier suspect dans la quarantaine chiffrée du service.
    /// </summary>
    QuarantineFile = 16,

    /// <summary>
    /// Restaure un élément depuis la quarantaine (réservé aux administrateurs).
    /// </summary>
    RestoreQuarantineItem = 17,

    /// <summary>
    /// Supprime définitivement un élément de la quarantaine (réservé aux administrateurs).
    /// </summary>
    DeleteQuarantineItem = 18,

    /// <summary>
    /// Interroge l'assistant IA local avec le contexte défensif du service.
    /// </summary>
    AskAssistant = 19,

    /// <summary>
    /// Récupère les menaces persistées dans le référentiel local.
    /// </summary>
    GetThreats = 20,

    /// <summary>
    /// Récupère les événements d'audit récents du référentiel local.
    /// </summary>
    GetAuditEvents = 21,

    /// <summary>Récupère l'état courant du moteur de politiques.</summary>
    GetPolicyStatus = 22,

    /// <summary>Analyse un fichier avec EMBER v2 sans déclencher d'action automatique.</summary>
    AnalyzeEmberFile = 23,

    /// <summary>Retourne l'inventaire TCP actif observé par le service.</summary>
    GetActiveNetworkConnections = 24,

    /// <summary>Construit un graphe à partir des signaux récents observés par le service.</summary>
    CorrelateRecentSignals = 25,

    /// <summary>Vérifie le manifeste signé configuré et liste les composants disponibles.</summary>
    CheckForUpdates = 26,

    /// <summary>Télécharge un composant référencé dans le manifeste signé vers la zone de staging.</summary>
    DownloadUpdate = 27,

    /// <summary>Retourne l'état d'un téléchargement de mise à jour asynchrone.</summary>
    GetUpdateDownloadJob = 28
}
