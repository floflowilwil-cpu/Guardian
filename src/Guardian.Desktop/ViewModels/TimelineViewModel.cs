using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using Guardian.Desktop.Services;

namespace Guardian.Desktop.ViewModels;

/// <summary>Ligne affichée dans la chronologie.</summary>
public sealed class TimelineRow
{
    public TimelineRow(TimelineEntry entry)
    {
        Entry = entry;
        WhenText = entry.When.ToString("dd/MM HH:mm", CultureInfo.CurrentCulture);
    }

    public TimelineEntry Entry { get; }

    public string Title => Entry.Title;

    public string Detail => Entry.Detail;

    public string WhenText { get; }

    public string Glyph => Entry.Kind switch
    {
        TimelineKind.Threat => "\uE7BA",
        TimelineKind.Scan => "\uE721",
        TimelineKind.Alert => "\uE7E7",
        _ => "\uE72E",
    };

    public string AccentColor => Entry.Tone switch
    {
        StatusTone.Good => "#34D399",
        StatusTone.Warning => "#FBBF24",
        StatusTone.Bad => "#FF5368",
        _ => "#38BDF8",
    };
}

/// <summary>
/// Chronologie unifiée : analyses, menaces, alertes et actions enregistrées par le service.
/// Les actions viennent du journal d'audit (rafraîchi au plus toutes les 30 secondes).
/// </summary>
public sealed class TimelineViewModel : ObservableObject, IPage
{
    private static readonly TimeSpan ActivityRefreshInterval = TimeSpan.FromSeconds(30);

    private readonly IGuardianClient _client;
    private readonly ScanHistoryStore _history;
    private readonly NotificationsViewModel _notifications;
    private IReadOnlyList<ThreatItem> _threats = Array.Empty<ThreatItem>();
    private IReadOnlyList<ActivityEvent> _activity = Array.Empty<ActivityEvent>();
    private string _threatKey = string.Empty;
    private int _filterIndex;
    private DateTime _lastActivityFetch = DateTime.MinValue;
    private bool _fetching;

    public TimelineViewModel(IGuardianClient client, ScanHistoryStore history, NotificationsViewModel notifications)
    {
        _client = client;
        _history = history;
        _notifications = notifications;

        _history.Changed += () => OnUi(Rebuild);
        _notifications.Items.CollectionChanged += (_, _) => Rebuild();
        Loc.LanguageChanged += Rebuild;
        Rebuild();
    }

    public ObservableCollection<TimelineRow> Rows { get; } = new();

    public bool HasRows => Rows.Count > 0;

    // 0 = tout, 1 = menaces, 2 = analyses, 3 = alertes, 4 = actions
    public int FilterIndex
    {
        get => _filterIndex;
        set
        {
            if (value >= 0 && Set(ref _filterIndex, value))
            {
                Rebuild();
            }
        }
    }

    public void Apply(GuardianSnapshot snapshot)
    {
        var key = string.Join('|', snapshot.Threats.Select(t => t.Id));
        if (key != _threatKey)
        {
            _threatKey = key;
            _threats = snapshot.Threats;
            Rebuild();
        }

        if (!_fetching && DateTime.UtcNow - _lastActivityFetch >= ActivityRefreshInterval)
        {
            _ = RefreshActivityAsync();
        }
    }

    private async Task RefreshActivityAsync()
    {
        _fetching = true;
        try
        {
            _activity = await _client.GetRecentActivityAsync(100);
            Rebuild();
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Actualisation de la chronologie");
        }
        finally
        {
            _lastActivityFetch = DateTime.UtcNow;
            _fetching = false;
        }
    }

    private static void OnUi(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            dispatcher.BeginInvoke(action);
        }
    }

    private void Rebuild()
    {
        var entries = new List<TimelineEntry>();
        entries.AddRange(_history.Records.Select(TimelineBuilder.FromScan));
        entries.AddRange(_threats.Select(TimelineBuilder.FromThreat));
        entries.AddRange(_notifications.Items
            .Where(n => !TimelineBuilder.IsThreatNotification(n.Title))
            .Select(TimelineBuilder.FromNotification));
        entries.AddRange(_activity.Select(TimelineBuilder.FromActivity));

        IEnumerable<TimelineEntry> filtered = _filterIndex switch
        {
            1 => entries.Where(e => e.Kind == TimelineKind.Threat),
            2 => entries.Where(e => e.Kind == TimelineKind.Scan),
            3 => entries.Where(e => e.Kind == TimelineKind.Alert),
            4 => entries.Where(e => e.Kind == TimelineKind.Action),
            _ => entries,
        };

        Rows.Clear();
        foreach (var entry in TimelineBuilder.Merge(filtered))
        {
            Rows.Add(new TimelineRow(entry));
        }

        Raise(nameof(HasRows));
    }
}
