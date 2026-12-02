using System.Collections.ObjectModel;
using System.Windows.Input;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using Guardian.Desktop.Services;

namespace Guardian.Desktop.ViewModels;

public sealed class ThreatsViewModel : ObservableObject, IPage
{
    private readonly IGuardianClient _client;
    private ThreatItem? _selected;
    private int _blocked;
    private int _inQuarantine;
    private int _events;
    private bool _showDetails;
    private string _message = string.Empty;
    private string _emberMessage = string.Empty;
    private string _correlationSummary = string.Empty;

    public ThreatsViewModel(IGuardianClient client)
    {
        _client = client;
        QuarantineCommand = new AsyncRelayCommand(QuarantineAsync, () => Selected is not null);
        ToggleDetailsCommand = new RelayCommand(() => ShowDetails = !ShowDetails, () => Selected is not null);
        AnalyzeEmberCommand = new AsyncRelayCommand(AnalyzeEmberAsync, () => Selected is not null);
        CorrelateCommand = new AsyncRelayCommand(CorrelateAsync);
    }

    public ObservableCollection<ThreatItem> Threats { get; } = new();

    public ICommand QuarantineCommand { get; }

    public ICommand ToggleDetailsCommand { get; }

    public ICommand AnalyzeEmberCommand { get; }

    public ICommand CorrelateCommand { get; }

    public ThreatItem? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                ShowDetails = false;
                Raise(nameof(RiskText));
            }
        }
    }

    public string RiskText => Selected?.Risk switch
    {
        RiskLevel.High => Loc.T("Élevé"),
        RiskLevel.Medium => Loc.T("Moyen"),
        RiskLevel.Low => Loc.T("Faible"),
        _ => string.Empty,
    };

    public int Blocked { get => _blocked; private set => Set(ref _blocked, value); }

    public int InQuarantine { get => _inQuarantine; private set => Set(ref _inQuarantine, value); }

    public int Events { get => _events; private set => Set(ref _events, value); }

    public bool ShowDetails { get => _showDetails; private set => Set(ref _showDetails, value); }

    public string Message { get => _message; private set => Set(ref _message, value); }

    public string EmberMessage { get => _emberMessage; private set => Set(ref _emberMessage, value); }

    public string CorrelationSummary { get => _correlationSummary; private set => Set(ref _correlationSummary, value); }

    public void Apply(GuardianSnapshot s)
    {
        var selectedId = Selected?.Id;
        Threats.Clear();
        foreach (var t in s.Threats)
        {
            Threats.Add(t);
        }

        Selected = Threats.FirstOrDefault(t => t.Id == selectedId) ?? Threats.FirstOrDefault();
        Blocked = s.BlockedThreats;
        InQuarantine = s.Quarantine.Count;
        Events = s.EventCount;
    }

    private async Task QuarantineAsync()
    {
        if (Selected is null)
        {
            return;
        }

        var ok = await _client.QuarantineThreatAsync(Selected.Id);
        Message = ok
            ? Loc.T("Menace mise en quarantaine.")
            : string.IsNullOrWhiteSpace(_client.LastError)
                ? Loc.T("Le service n'a pas pu traiter la demande.")
                : Loc.T(_client.LastError);
    }

    private async Task AnalyzeEmberAsync()
    {
        if (Selected is null)
        {
            return;
        }

        EmberMessage = Loc.T("Analyse EMBER v2 en cours…");
        var result = await _client.AnalyzeEmberFileAsync(Selected.Path);
        EmberMessage = result is null
            ? (_client.LastError ?? Loc.T("Le modèle EMBER v2 n'est pas configuré dans le service."))
            : string.Format(
                System.Globalization.CultureInfo.CurrentCulture,
                Loc.T("EMBER v2 — score brut {0:F6} · modèle {1} · non calibré, aucune action automatique."),
                result.RawMaliciousScore,
                result.ModelVersion);
    }

    private async Task CorrelateAsync()
    {
        CorrelationSummary = Loc.T("Corrélation des signaux récents en cours…");
        var graph = await _client.CorrelateRecentSignalsAsync();
        if (graph is null)
        {
            CorrelationSummary = _client.LastError ?? Loc.T("Le service de corrélation n'est pas joignable.");
            return;
        }

        CorrelationSummary = graph.Edges.Count == 0
            ? string.Format(Loc.T("{0} signaux observés; aucune relation étayée trouvée."), graph.Nodes.Count)
            : string.Join(Environment.NewLine, graph.Edges.Take(5).Select(edge =>
                $"{edge.SourceNodeId} — {edge.RelationType} ({edge.Confidence:P0}) → {edge.TargetNodeId}"));
    }
}
