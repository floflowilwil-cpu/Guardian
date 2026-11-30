using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Input;
using Guardian.Contracts.Common;
using Guardian.Contracts.Notifications;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;

namespace Guardian.Desktop.ViewModels;

/// <summary>Ligne affichée dans le centre de notifications.</summary>
public sealed class NotificationItem : ObservableObject
{
    private bool _isRead;

    public NotificationItem(NotificationDto dto)
    {
        Id = dto.Id;
        Title = dto.Title;
        Message = dto.Message;
        Source = dto.Source;
        Severity = dto.Severity;
        CreatedAt = dto.CreatedAt.LocalDateTime;
        When = CreatedAt.ToString("dd/MM HH:mm", CultureInfo.CurrentCulture);
        _isRead = dto.IsRead;
    }

    public Guid Id { get; }

    public string Title { get; }

    public string Message { get; }

    public string Source { get; }

    public EventSeverity Severity { get; }

    public DateTime CreatedAt { get; }

    public string When { get; }

    public bool IsRead
    {
        get => _isRead;
        set
        {
            if (Set(ref _isRead, value))
            {
                Raise(nameof(IsUnread));
            }
        }
    }

    public bool IsUnread => !_isRead;

    public string Glyph => Severity >= EventSeverity.Medium ? "\uE7BA" : "\uE946";

    public string AccentColor => Severity switch
    {
        EventSeverity.Critical => "#FF5368",
        EventSeverity.High => "#FB923C",
        EventSeverity.Medium => "#FBBF24",
        EventSeverity.Low => "#34D399",
        _ => "#38BDF8",
    };
}

/// <summary>
/// Centre de notifications : affiche l'historique et génère des notifications à partir
/// des changements d'état reçus du service (aucune action n'est déclenchée ici).
/// </summary>
public sealed class NotificationsViewModel : ObservableObject, IPage
{
    private const int MaxItems = 200;

    private readonly INotificationService _service;
    private readonly HashSet<Guid> _seenThreats = new();
    private ProtectionState _previousState = ProtectionState.Unknown;
    private bool _baselineDone;
    private bool _previousDefinitionsUpToDate = true;
    private int _unreadCount;

    public NotificationsViewModel(INotificationService service)
    {
        _service = service;
        _service.NotificationPublished += OnPublished;

        MarkAllReadCommand = new RelayCommand(MarkAllRead);
        ClearCommand = new RelayCommand(Clear);
        MarkReadCommand = new RelayCommand(p =>
        {
            if (p is NotificationItem item)
            {
                MarkRead(item);
            }
        });

        Loc.LanguageChanged += () => Raise(nameof(Summary));
    }

    /// <summary>Levé quand le nombre de notifications non lues change (pastille du menu).</summary>
    public event Action<int>? UnreadChanged;

    public ObservableCollection<NotificationItem> Items { get; } = new();

    public ICommand MarkAllReadCommand { get; }

    public ICommand ClearCommand { get; }

    public ICommand MarkReadCommand { get; }

    public bool HasItems => Items.Count > 0;

    public int UnreadCount { get => _unreadCount; private set => Set(ref _unreadCount, value); }

    public string Summary => string.Format(CultureInfo.CurrentCulture, Loc.T("{0} non lue(s) sur {1}"), UnreadCount, Items.Count);

    public void Apply(GuardianSnapshot s)
    {
        if (!_baselineDone)
        {
            // On attend le premier état réel du service : pas de rafale de notifications au démarrage.
            _previousState = s.State;
            if (s.State == ProtectionState.Unknown)
            {
                return;
            }

            _baselineDone = true;
            foreach (var t in s.Threats)
            {
                _seenThreats.Add(t.Id);
            }

            if (s.State is ProtectionState.Degraded or ProtectionState.OutOfDate or ProtectionState.Stopped)
            {
                PublishStateChange(s.State);
            }

            CheckDefinitions(s, baseline: true);

            if (s.Threats.Count > 0)
            {
                Publish(
                    EventSeverity.Medium,
                    Loc.T("Menaces en attente"),
                    string.Format(CultureInfo.CurrentCulture, Loc.T("{0} menace(s) en attente d'examen."), s.Threats.Count));
            }

            return;
        }

        if (s.State != _previousState)
        {
            _previousState = s.State;
            PublishStateChange(s.State);
        }

        CheckDefinitions(s, baseline: false);

        foreach (var t in s.Threats)
        {
            if (_seenThreats.Add(t.Id))
            {
                Publish(MapRisk(t.Risk), Loc.T("Nouvelle menace détectée"), t.Name);
            }
        }
    }

    /// <summary>Signale une base de définitions non à jour (par exemple signatures intégrées seulement), sans doublon avec l'état « obsolète ».</summary>
    private void CheckDefinitions(GuardianSnapshot s, bool baseline)
    {
        var changed = baseline || s.DefinitionsUpToDate != _previousDefinitionsUpToDate;
        _previousDefinitionsUpToDate = s.DefinitionsUpToDate;
        if (changed && !s.DefinitionsUpToDate && s.State != ProtectionState.OutOfDate)
        {
            Publish(EventSeverity.Medium, Loc.T("Définitions de sécurité"), Loc.T("Des définitions sont obsolètes."));
        }
    }

    private static EventSeverity MapRisk(RiskLevel risk) => risk switch
    {
        RiskLevel.High => EventSeverity.High,
        RiskLevel.Medium => EventSeverity.Medium,
        _ => EventSeverity.Low,
    };

    private void PublishStateChange(ProtectionState state)
    {
        var (severity, message) = state switch
        {
            ProtectionState.Healthy => (EventSeverity.Info, Loc.T("La protection est opérationnelle.")),
            ProtectionState.Degraded => (EventSeverity.Medium, Loc.T("La protection est dégradée.")),
            ProtectionState.OutOfDate => (EventSeverity.Medium, Loc.T("Des définitions sont obsolètes.")),
            ProtectionState.Stopped => (EventSeverity.Critical, Loc.T("Le service Guardian est arrêté.")),
            _ => (EventSeverity.Low, Loc.T("L'état de la protection est inconnu.")),
        };

        Publish(severity, Loc.T("État de la protection"), message);
    }

    private void Publish(EventSeverity severity, string title, string message)
    {
        try
        {
            _ = _service.PublishAsync(new NotificationDto(Guid.NewGuid(), DateTimeOffset.Now, severity, title, message, "Guardian"));
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Publication d'une notification");
        }
    }

    private void OnPublished(object? sender, NotificationDto dto)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            Add(dto);
        }
        else
        {
            dispatcher.BeginInvoke(new Action(() => Add(dto)));
        }
    }

    private void Add(NotificationDto dto)
    {
        Items.Insert(0, new NotificationItem(dto));
        while (Items.Count > MaxItems)
        {
            Items.RemoveAt(Items.Count - 1);
        }

        Refresh();
    }

    private void MarkRead(NotificationItem item)
    {
        if (item.IsRead)
        {
            return;
        }

        item.IsRead = true;
        _ = _service.MarkAsReadAsync(item.Id);
        Refresh();
    }

    private void MarkAllRead()
    {
        foreach (var item in Items)
        {
            item.IsRead = true;
        }

        _ = _service.MarkAllAsReadAsync();
        Refresh();
    }

    private void Clear()
    {
        Items.Clear();
        _ = _service.ClearAsync();
        Refresh();
    }

    /// <summary>Recalcule les compteurs ; le mode silencieux ne compte que les gravités moyennes et plus.</summary>
    private void Refresh()
    {
        var silent = UiPreferences.Load().SilentMode;
        UnreadCount = Items.Count(i => i.IsUnread && (!silent || i.Severity >= EventSeverity.Medium));
        Raise(nameof(HasItems));
        Raise(nameof(Summary));
        UnreadChanged?.Invoke(UnreadCount);
    }
}
