using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Markup;

namespace Guardian.Desktop.Infrastructure;

/// <summary>
/// Localisation FR/EN. Le texte français sert de clé : sans traduction, il est affiché tel quel.
/// Le changement de langue est immédiat (les liaisons {loc:Loc '...'} se rafraîchissent seules).
/// </summary>
public sealed class Loc : INotifyPropertyChanged
{
    public static Loc Instance { get; } = new();

    public static bool IsEnglish { get; private set; }

    /// <summary>Levée après chaque changement de langue (pour recalculer les textes des ViewModels).</summary>
    public static event Action? LanguageChanged;

    public event PropertyChangedEventHandler? PropertyChanged;

    public int Revision { get; private set; }

    public static void SetLanguage(string? language)
    {
        var english = string.Equals(language, "English", StringComparison.OrdinalIgnoreCase);
        if (english == IsEnglish)
        {
            return;
        }

        IsEnglish = english;
        Instance.Revision++;
        Instance.PropertyChanged?.Invoke(Instance, new PropertyChangedEventArgs(nameof(Revision)));
        LanguageChanged?.Invoke();
    }

    /// <summary>Traduit un texte français (retourne le texte d'origine si aucune traduction n'existe).</summary>
    public static string T(string french) =>
        IsEnglish && English.TryGetValue(french, out var value) ? value : french;

    private static readonly Dictionary<string, string> English = new()
    {
        ["Annuler"] = "Cancel",
        ["effectuée."] = "completed.",
        ["Menace mise en quarantaine."] = "Threat quarantined.",
        ["Menace introuvable : actualisez la liste."] = "Threat not found: refresh the list.",
        ["La destination existe déjà : restauration refusée pour ne rien écraser."] = "The destination already exists: restore refused so nothing is overwritten.",
        ["Fichier trop volumineux pour la quarantaine."] = "File too large for quarantine.",
        ["L'empreinte du fichier restauré ne correspond pas."] = "The restored file's hash does not match.",
        ["Les détails d'une menace apparaîtront ici."] = "Threat details will appear here.",
        ["Automatique"] = "Automatic",
        ["Clair"] = "Light",
        ["Démarrer l'analyse"] = "Start scan",
        ["Mettre en quarantaine"] = "Quarantine",
        ["Restaurer"] = "Restore",
        ["Sombre"] = "Dark",
        ["Supprimer"] = "Delete",
        ["Voir les détails"] = "View details",
        ["Activité récente"] = "Recent activity",
        ["Activité réseau"] = "Network activity",
        ["Analyse complète"] = "Full scan",
        ["Analyse en cours..."] = "Scan in progress...",
        ["Analyse personnalisée"] = "Custom scan",
        ["Analyse rapide"] = "Quick scan",
        ["Apparence"] = "Appearance",
        ["Assistant Guardian IA"] = "Guardian AI Assistant",
        ["Aucune donnée ne quitte l'appareil."] = "No data leaves the device.",
        ["Aucune donnée réseau disponible."] = "No network data available.",
        ["Aucune menace à afficher."] = "No threats to display.",
        ["Centre d'analyse"] = "Scan center",
        ["Centre des menaces"] = "Threat center",
        ["Cette page sera disponible dans une prochaine version."] = "This page will be available in a future version.",
        ["Choisissez votre type d'analyse"] = "Choose your scan type",
        ["Compatible Windows 10 / 11"] = "Compatible with Windows 10 / 11",
        ["Confidentialité et notifications"] = "Privacy and notifications",
        ["Connexions actives"] = "Active connections",
        ["Connexions suspectes"] = "Suspicious connections",
        ["Des performances optimisées"] = "Optimized performance",
        ["Définitions"] = "Definitions",
        ["Détails de la menace sélectionnée"] = "Selected threat details",
        ["Détecter. Protéger. Réagir."] = "Detect. Protect. Respond.",
        ["ESPACE DE SÉCURITÉ"] = "SECURITY SPACE",
        ["En quarantaine"] = "In quarantine",
        ["Fichiers sensibles et zones critiques"] = "Sensitive files and critical areas",
        ["IA locale"] = "Local AI",
        ["Lancer un scan"] = "Start a scan",
        ["Langue"] = "Language",
        ["Les fichiers isolés ne peuvent pas être exécutés."] = "Isolated files cannot be executed.",
        ["Les fichiers suspects sont isolés et sécurisés."] = "Suspicious files are isolated and secured.",
        ["Menaces bloquées"] = "Blocked threats",
        ["Mises à jour"] = "Updates",
        ["Mode hors ligne"] = "Offline mode",
        ["Mode silencieux"] = "Silent mode",
        ["Moteur IA"] = "AI engine",
        ["Niveau de risque : "] = "Risk level: ",
        ["Nom"] = "Name",
        ["Paramètres"] = "Settings",
        ["Principales destinations"] = "Top destinations",
        ["Protection active"] = "Active protection",
        ["Quarantaine sécurisée"] = "Secure quarantine",
        ["Quarantaine"] = "Quarantine",
        ["Rapports"] = "Reports",
        ["Risque"] = "Risk",
        ["Réduit les notifications sans désactiver les protections."] = "Reduces notifications without disabling protections.",
        ["Thème de l'application"] = "Application theme",
        ["Tout votre système"] = "Your entire system",
        ["Une protection complète"] = "Complete protection",
        ["Une sécurité complète, intelligente et transparente."] = "Complete, intelligent and transparent security.",
        ["Votre vie privée respectée"] = "Your privacy respected",
        ["Vue d'ensemble"] = "Overview",
        ["État des moteurs"] = "Engine status",
        ["Événements"] = "Events",
        ["•  Votre allié sécurité sur Windows"] = "•  Your security ally on Windows",
        ["Agrandir"] = "Maximize",
        ["Envoyer"] = "Send",
        ["Fermer"] = "Close",
        ["Réduire"] = "Minimize",
        ["Accueil"] = "Home",
        ["Analyse"] = "Scan",
        ["Menaces"] = "Threats",
        ["Réseau"] = "Network",
        ["Système"] = "System",
        ["IA Assistant"] = "AI Assistant",
        ["Surveillance système"] = "System monitoring",
        ["Historique et rapports"] = "History and reports",
        ["Sélectionnez vos dossiers"] = "Select your folders",
        ["Protégé"] = "Protected",
        ["Protection partielle"] = "Partial protection",
        ["Définitions obsolètes"] = "Outdated definitions",
        ["Protection arrêtée"] = "Protection stopped",
        ["État inconnu"] = "Unknown state",
        ["Votre appareil est sécurisé"] = "Your device is secure",
        ["Un ou plusieurs moteurs sont dégradés"] = "One or more engines are degraded",
        ["Mettez à jour les définitions"] = "Update the definitions",
        ["Le service Guardian est arrêté"] = "The Guardian service is stopped",
        ["En attente du service Guardian"] = "Waiting for the Guardian service",
        ["Inconnu"] = "Unknown",
        ["Actif"] = "Active",
        ["Inactif"] = "Inactive",
        ["À jour"] = "Up to date",
        ["Obsolètes"] = "Outdated",
        ["Active"] = "Active",
        ["Inactive"] = "Inactive",
        ["Aucune donnée : le service Guardian ne répond pas."] = "No data: the Guardian service is not responding.",
        ["Aucune menace détectée récemment"] = "No threat detected recently",
        ["menace(s) détectée(s) récemment"] = "threat(s) detected recently",
        ["Protection en temps réel"] = "Real-time protection",
        ["Activée et opérationnelle"] = "Enabled and operational",
        ["Dégradée : au moins un moteur ne répond pas normalement"] = "Degraded: at least one engine is not responding normally",
        ["Opérationnelle, définitions à mettre à jour"] = "Operational, definitions need updating",
        ["Arrêtée"] = "Stopped",
        ["Dégradée"] = "Degraded",
        ["Obsolète"] = "Outdated",
        ["Inconnue"] = "Unknown",
        ["Aucune menace détectée. Dernière vérification :"] = "No threat detected. Last check:",
        ["menace(s) détectée(s). Dernière vérification :"] = "threat(s) detected. Last check:",
        ["inconnue"] = "unknown",
        ["aujourd'hui à"] = "today at",
        ["Élevé"] = "High",
        ["Moyen"] = "Medium",
        ["Faible"] = "Low",
        ["Demande de mise en quarantaine envoyée au service."] = "Quarantine request sent to the service.",
        ["Le service n'a pas pu traiter la demande."] = "The service could not process the request.",
        ["Restauration"] = "Restoration",
        ["Suppression"] = "Deletion",
        ["demandée au service."] = "requested from the service.",
        ["Éléments en quarantaine"] = "Quarantined items",
        ["Sélectionnez au moins un élément."] = "Select at least one item.",
        ["Supprimer définitivement {0} élément(s) ? Cette action est irréversible."] = "Permanently delete {0} item(s)? This action cannot be undone.",
        ["Bonjour ! Je suis Guardian IA. Comment puis-je vous aider ?"] = "Hello! I'm Guardian AI. How can I help you?",
        ["Pourquoi ce fichier est-il bloqué ?"] = "Why is this file blocked?",
        ["Voir les menaces liées"] = "View related threats",
        ["Analyser un fichier"] = "Analyze a file",
        ["L'assistant local n'est pas joignable : le service Guardian ne répond pas."] = "The local assistant is unreachable: the Guardian service is not responding.",
        ["Impossible de lancer l'analyse : le service Guardian ne répond pas."] = "Unable to start the scan: the Guardian service is not responding.",
        ["Analyse annulée."] = "Scan cancelled.",
        ["Analyse terminée : {0} fichier(s) analysé(s), {1} ignoré(s), {2} menace(s)."] = "Scan complete: {0} file(s) scanned, {1} skipped, {2} threat(s).",
        ["L'analyse a échoué : {0}"] = "The scan failed: {0}",
        ["Fichiers analysés"] = "Files scanned",
        ["en cours..."] = "in progress...",
        ["Tous les moteurs sont opérationnels"] = "All engines are operational",
        ["Certains moteurs sont dégradés"] = "Some engines are degraded",
        ["Des définitions sont obsolètes"] = "Some definitions are outdated",
        ["État des moteurs inconnu"] = "Engine status unknown",
        ["Analyse des fichiers"] = "File scanning",
        ["Protection réseau"] = "Network protection",
        ["Protection comportementale"] = "Behavioral protection",
        ["Autres"] = "Others",
        // --- Pages Système et Rapports ---
        ["30 derniers jours"] = "Last 30 days",
        ["30 jours"] = "30 days",
        ["7 derniers jours"] = "Last 7 days",
        ["7 jours"] = "7 days",
        ["Accès inter-processus"] = "Inter-process access",
        ["Activez l'intégrité de la mémoire (VBS) pour renforcer la protection du noyau."] = "Turn on memory integrity (VBS) to strengthen kernel protection.",
        ["Activez l'intégrité de la mémoire dans Sécurité Windows."] = "Turn on memory integrity in Windows Security.",
        ["Activité fichiers anormale"] = "Abnormal file activity",
        ["Analyses effectuées"] = "Scans performed",
        ["Annulée"] = "Cancelled",
        ["Aucun événement récent."] = "No recent events.",
        ["Aucune analyse enregistrée"] = "No scan recorded",
        ["Aucune analyse enregistrée sur cette période."] = "No scan recorded in this period.",
        ["Aucune donnée système"] = "No system data",
        ["Aucune protection Windows observée"] = "No Windows protection observed",
        ["Auto-intégrité"] = "Self-integrity",
        ["Certaines protections n'ont pas pu être vérifiées"] = "Some protections could not be verified",
        ["Changement de protection"] = "Protection change",
        ["Chemin"] = "Path",
        ["Contrôle de compte (UAC)"] = "User Account Control (UAC)",
        ["Contrôle de compte utilisateur activé."] = "User Account Control is enabled.",
        ["Credential Guard"] = "Credential Guard",
        ["Critique"] = "Critical",
        ["Date"] = "Date",
        ["Dernière analyse :"] = "Last scan:",
        ["Dernière lecture :"] = "Last read:",
        ["Données CSV"] = "CSV data",
        ["Droits de Guardian :"] = "Guardian privileges:",
        ["Durée"] = "Duration",
        ["Durée (s)"] = "Duration (s)",
        ["Démarrage / persistance"] = "Startup / persistence",
        ["Démarrage sécurisé"] = "Secure Boot",
        ["Démarrage sécurisé activé."] = "Secure Boot is enabled.",
        ["Effacer l'historique"] = "Clear history",
        ["Effacer tout l'historique des analyses ? Cette action est irréversible."] = "Clear the entire scan history? This action cannot be undone.",
        ["Exporter le rapport"] = "Export report",
        ["Fichiers"] = "Files",
        ["Fichiers ignorés"] = "Files skipped",
        ["Guardian observe ces protections en lecture seule : il ne les modifie jamais."] = "Guardian observes these protections read-only: it never changes them.",
        ["Guardian — Rapport de sécurité"] = "Guardian — Security report",
        ["Généré le"] = "Generated on",
        ["Historique des analyses"] = "Scan history",
        ["Historique effacé."] = "History cleared.",
        ["Info"] = "Info",
        ["L'export a échoué : {0}"] = "Export failed: {0}",
        ["Lancer une analyse"] = "Start a scan",
        ["Le pare-feu a été désactivé puis réactivé."] = "The firewall was turned off then back on.",
        ["Le service Guardian ne répond pas : l'état de Windows est inconnu."] = "The Guardian service is not responding: the state of Windows is unknown.",
        ["Les protections Windows sont actives"] = "Windows protections are active",
        ["Menaces de la dernière analyse"] = "Threats from the last scan",
        ["Menaces détectées"] = "Threats detected",
        ["Microsoft Defender"] = "Microsoft Defender",
        ["Module TPM"] = "TPM module",
        ["Non activée sur cet appareil."] = "Not enabled on this device.",
        ["Nouveau processus démarré."] = "New process started.",
        ["Nouvelle entrée de démarrage ajoutée."] = "New startup entry added.",
        ["Nécessite les droits administrateur"] = "Requires administrator rights",
        ["Pare-feu Windows"] = "Windows Firewall",
        ["Processus"] = "Process",
        ["Processus LSASS protégé."] = "LSASS process is protected.",
        ["Profils domaine, privé et public actifs."] = "Domain, private and public profiles are active.",
        ["Protection LSASS"] = "LSASS protection",
        ["Protection en temps réel activée."] = "Real-time protection is enabled.",
        ["Protections Windows"] = "Windows protections",
        ["Période"] = "Period",
        ["Périphérique USB"] = "USB device",
        ["Périphérique USB connecté."] = "USB device connected.",
        ["Rapport HTML"] = "HTML report",
        ["Rapport exporté : {0}"] = "Report exported: {0}",
        ["Recommandations"] = "Recommendations",
        ["Registre"] = "Registry",
        ["Résultat"] = "Result",
        ["Suivez vos analyses, vos menaces et exportez un rapport."] = "Track your scans and threats, and export a report.",
        ["Sécurité par virtualisation (VBS)"] = "Virtualization-based security (VBS)",
        ["TPM 2.0 présent et prêt."] = "TPM 2.0 present and ready.",
        ["Terminée"] = "Completed",
        ["Tout"] = "All",
        ["Tout l'historique"] = "Entire history",
        ["Type"] = "Type",
        ["Version de Windows inconnue"] = "Unknown Windows version",
        ["administrateur"] = "administrator",
        ["inconnus"] = "unknown",
        ["protections actives"] = "active protections",
        ["système"] = "system",
        ["utilisateur standard"] = "standard user",
        ["{0} protection(s) Windows inactive(s)"] = "{0} Windows protection(s) inactive",
        ["Échec"] = "Failed",
        ["État de la protection"] = "Protection status",
        ["État non lisible sans droits élevés."] = "State cannot be read without elevated rights.",
        ["Événements récents"] = "Recent events",
        ["Notifications"] = "Notifications",
        ["Tout marquer comme lu"] = "Mark all as read",
        ["Effacer"] = "Clear",
        ["Aucune notification."] = "No notifications.",
        ["Cliquez sur une notification pour la marquer comme lue."] = "Click a notification to mark it as read.",
        ["{0} non lue(s) sur {1}"] = "{0} unread of {1}",
        ["État de la protection"] = "Protection status",
        ["La protection est opérationnelle."] = "Protection is operational.",
        ["La protection est dégradée."] = "Protection is degraded.",
        ["Des définitions sont obsolètes."] = "Definitions are out of date.",
        ["Le service Guardian est arrêté."] = "The Guardian service is stopped.",
        ["L'état de la protection est inconnu."] = "Protection status is unknown.",
        ["Nouvelle menace détectée"] = "New threat detected",
        ["Menaces en attente"] = "Threats pending",
        ["Exclusions d'analyse"] = "Scan exclusions",
        ["Les dossiers exclus ne sont pas analysés. N'excluez que des dossiers de confiance."] = "Excluded folders are not scanned. Only exclude folders you trust.",
        ["Ajouter un dossier..."] = "Add a folder...",
        ["Aucun dossier exclu."] = "No excluded folders.",
        ["Dossier à exclure des analyses"] = "Folder to exclude from scans",
        ["Dossier exclu des analyses."] = "Folder excluded from scans.",
        ["Ce dossier est déjà exclu."] = "This folder is already excluded.",
        ["Ce dossier est trop large ou protégé : exclusion refusée."] = "This folder is too broad or protected: exclusion refused.",
        ["Dossier invalide."] = "Invalid folder.",
        ["Analyse planifiée"] = "Scheduled scan",
        ["Lancée automatiquement tant que Guardian est ouvert."] = "Runs automatically while Guardian is open.",
        ["Quotidienne"] = "Daily",
        ["Hebdomadaire"] = "Weekly",
        ["Lun"] = "Mon",
        ["Mar"] = "Tue",
        ["Mer"] = "Wed",
        ["Jeu"] = "Thu",
        ["Ven"] = "Fri",
        ["Sam"] = "Sat",
        ["Dim"] = "Sun",
        ["À"] = "At",
        ["Aucune analyse planifiée."] = "No scheduled scan.",
        ["Prochaine analyse : {0}"] = "Next scan: {0}",
        ["Une analyse {0} planifiée vient de démarrer."] = "A scheduled {0} scan has just started.",
        ["complète"] = "full",
        ["rapide"] = "quick",
        ["Sandbox"] = "Sandbox",
        ["Sandbox disponible"] = "Sandbox available",
        ["Sandbox indisponible"] = "Sandbox unavailable",
        ["État de la sandbox inconnu."] = "Sandbox status unknown.",
        ["Le fichier n'est jamais exécuté directement sur votre ordinateur."] = "The file is never run directly on your computer.",
        ["Limites appliquées"] = "Applied limits",
        ["Durée maximale"] = "Maximum duration",
        ["{0} min"] = "{0} min",
        ["Mo"] = "MB",
        ["Mémoire"] = "Memory",
        ["Cœurs processeur"] = "CPU cores",
        ["Disque"] = "Disk",
        ["Processus"] = "Processes",
        ["Réseau"] = "Network",
        ["Désactivé"] = "Disabled",
        ["Simulé"] = "Simulated",
        ["Analyser un fichier"] = "Analyze a file",
        ["Choisir un fichier..."] = "Choose a file...",
        ["Analyser dans la sandbox"] = "Analyze in the sandbox",
        ["Aucun fichier choisi"] = "No file chosen",
        ["Fichier à analyser dans la sandbox"] = "File to analyze in the sandbox",
        ["Analyse terminée"] = "Analysis completed",
        ["Délai dépassé"] = "Timed out",
        ["Analyse annulée"] = "Analysis cancelled",
        ["Analyse échouée"] = "Analysis failed",
        ["Aucun comportement dangereux observé"] = "No dangerous behavior observed",
        ["Comportement suspect"] = "Suspicious behavior",
        ["Comportement malveillant"] = "Malicious behavior",
        ["Verdict non concluant"] = "Inconclusive verdict",
        ["L'analyse n'a pas pu être lancée."] = "The analysis could not be started.",
        ["{0} menace(s) en attente d'examen."] = "{0} threat(s) awaiting review.",
    };
}

/// <summary>Extension XAML : <c>Text="{loc:Loc 'Analyse rapide'}"</c>.</summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class LocExtension : MarkupExtension
{
    public LocExtension()
    {
    }

    public LocExtension(string key) => Key = key;

    public string Key { get; set; } = string.Empty;

    public override object ProvideValue(IServiceProvider serviceProvider)
    {
        var binding = new Binding(nameof(Loc.Revision))
        {
            Source = Loc.Instance,
            Mode = BindingMode.OneWay,
            Converter = LocConverter.Instance,
            ConverterParameter = Key,
        };
        return binding.ProvideValue(serviceProvider);
    }
}

public sealed class LocConverter : IValueConverter
{
    public static LocConverter Instance { get; } = new();

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Loc.T(parameter as string ?? string.Empty);

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
