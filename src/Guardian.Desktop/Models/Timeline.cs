using System.Globalization;
using Guardian.Contracts.Common;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Services;
using Guardian.Desktop.ViewModels;

namespace Guardian.Desktop.Models;

/// <summary>Événement récent du service (journal d'audit), réduit à ce qui peut être affiché sans données personnelles.</summary>
public sealed record ActivityEvent(DateTime When, string Category, string Action, bool Succeeded);

public enum TimelineKind
{
    Threat,
    Scan,
    Alert,
    Action,
}

public sealed record TimelineEntry(DateTime When, TimelineKind Kind, string Title, string Detail, StatusTone Tone);

/// <summary>
/// Transforme les sources de l'interface (analyses, menaces, notifications, journal d'audit) en entrées de chronologie.
/// Aucun chemin de fichier, nom d'utilisateur ni identifiant de processus n'est repris : seulement des libellés.
/// </summary>
public static class TimelineBuilder
{
    private static readonly string[] ThreatNotificationTitles =
    [
        "Nouvelle menace détectée", "New threat detected", "Menaces en attente", "Threats pending",
    ];

    public static TimelineEntry FromScan(ScanRecord record) => new(
        record.StartedAt,
        TimelineKind.Scan,
        ReportFormat.KindLabel(record.Kind) + " — " + ReportFormat.OutcomeLabel(record.Outcome),
        string.Format(
            CultureInfo.CurrentCulture,
            Loc.T("{0} fichiers analysés, {1} menace(s)"),
            record.FilesScanned.ToString("N0", CultureInfo.CurrentCulture),
            record.Threats),
        record.Outcome switch
        {
            ScanOutcome.Failed => StatusTone.Bad,
            ScanOutcome.Cancelled => StatusTone.Warning,
            _ => record.Threats > 0 ? StatusTone.Bad : StatusTone.Good,
        });

    public static TimelineEntry FromThreat(ThreatItem threat) => new(
        threat.DetectedAt,
        TimelineKind.Threat,
        Loc.T("Menace détectée") + " : " + threat.Name,
        ReportFormat.RiskLabel(threat.Risk),
        threat.Risk switch
        {
            RiskLevel.High => StatusTone.Bad,
            RiskLevel.Medium => StatusTone.Warning,
            _ => StatusTone.Neutral,
        });

    public static TimelineEntry FromNotification(NotificationItem item) => new(
        item.CreatedAt,
        TimelineKind.Alert,
        item.Title,
        item.Message,
        item.Severity switch
        {
            EventSeverity.Critical or EventSeverity.High => StatusTone.Bad,
            EventSeverity.Medium => StatusTone.Warning,
            _ => StatusTone.Neutral,
        });

    public static TimelineEntry FromActivity(ActivityEvent activity) => new(
        activity.When,
        TimelineKind.Action,
        ActivityTitle(activity),
        activity.Succeeded ? Loc.T("Réussi") : Loc.T("Refusé ou échoué"),
        activity.Succeeded ? StatusTone.Good : StatusTone.Warning);

    /// <summary>Les notifications de menace font doublon avec les entrées « menace » : on les écarte de la chronologie.</summary>
    public static bool IsThreatNotification(string title) =>
        ThreatNotificationTitles.Contains(title, StringComparer.OrdinalIgnoreCase);

    /// <summary>Trie du plus récent au plus ancien et limite le nombre d'entrées.</summary>
    public static IReadOnlyList<TimelineEntry> Merge(IEnumerable<TimelineEntry> entries, int maxCount = 150) =>
        entries.OrderByDescending(e => e.When).Take(Math.Max(1, maxCount)).ToList();

    private static string ActivityTitle(ActivityEvent activity) => (activity.Category, activity.Action) switch
    {
        ("Quarantine", "QuarantineFile") => Loc.T("Fichier mis en quarantaine"),
        ("Quarantine", "RestoreQuarantineItem") => Loc.T("Élément restauré"),
        ("Quarantine", "DeleteQuarantineItem") => Loc.T("Élément supprimé"),
        ("AI", "AskAssistant") => Loc.T("Question à l'assistant"),
        _ => activity.Category + " — " + activity.Action,
    };
}
