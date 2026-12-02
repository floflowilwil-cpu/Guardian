using System.Collections.ObjectModel;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;

namespace Guardian.Desktop.ViewModels;

public sealed class ProtectionViewModel : ObservableObject, IPage
{
    private ProtectionState _state = ProtectionState.Unknown;
    private string _footer = Loc.T("Aucune donnée : le service Guardian ne répond pas.");
    private bool _hasPolicy;
    private string _policyTitle = string.Empty;
    private string _policyDescription = string.Empty;
    private string _guardrailText = string.Empty;
    private string _policyStats = string.Empty;
    private ProtectionState _guardrailState = ProtectionState.Unknown;

    public ProtectionViewModel()
    {
        Loc.LanguageChanged += () =>
        {
            Raise(nameof(Title));
            Raise(nameof(Subtitle));
        };
    }

    public ObservableCollection<EngineRow> Engines { get; } = new();

    public ProtectionState State
    {
        get => _state;
        private set
        {
            if (Set(ref _state, value))
            {
                Raise(nameof(Title));
                Raise(nameof(Subtitle));
            }
        }
    }

    public string Title => Loc.T("Protection en temps réel");

    public string Subtitle => State switch
    {
        ProtectionState.Healthy => Loc.T("Activée et opérationnelle"),
        ProtectionState.Degraded => Loc.T("Dégradée : au moins un moteur ne répond pas normalement"),
        ProtectionState.OutOfDate => Loc.T("Opérationnelle, définitions à mettre à jour"),
        ProtectionState.Stopped => Loc.T("Arrêtée"),
        _ => Loc.T("État inconnu"),
    };

    public string Footer { get => _footer; private set => Set(ref _footer, value); }

    /// <summary>Faux tant que le service n'a pas communiqué l'état de sa politique : la carte est alors masquée.</summary>
    public bool HasPolicy { get => _hasPolicy; private set => Set(ref _hasPolicy, value); }

    public string PolicyTitle { get => _policyTitle; private set => Set(ref _policyTitle, value); }

    public string PolicyDescription { get => _policyDescription; private set => Set(ref _policyDescription, value); }

    public string GuardrailText { get => _guardrailText; private set => Set(ref _guardrailText, value); }

    public ProtectionState GuardrailState { get => _guardrailState; private set => Set(ref _guardrailState, value); }

    public string PolicyStats { get => _policyStats; private set => Set(ref _policyStats, value); }

    public void Apply(GuardianSnapshot s)
    {
        State = s.State;
        Engines.Clear();
        foreach (var e in s.Engines)
        {
            Engines.Add(new EngineRow(e.Name, e.State));
        }

        ApplyPolicy(s.PolicyInfo);

        Footer = s.State == ProtectionState.Unknown
            ? Loc.T("Aucune donnée : le service Guardian ne répond pas.")
            : s.Threats.Count == 0
                ? $"{Loc.T("Aucune menace détectée. Dernière vérification :")} {Format(s.LastCheck)}"
                : $"{s.Threats.Count} {Loc.T("menace(s) détectée(s). Dernière vérification :")} {Format(s.LastCheck)}";
    }

    private void ApplyPolicy(PolicyOverview? p)
    {
        if (p is null)
        {
            HasPolicy = false;
            return;
        }

        var (name, description) = p.AutonomyLevel switch
        {
            0 => (Loc.T("Observation"), Loc.T("Guardian journalise et alerte, sans jamais agir seul.")),
            1 => (Loc.T("Assisté"), Loc.T("Guardian avertit et demande votre confirmation avant toute action.")),
            2 => (Loc.T("Semi-autonome"), Loc.T("Guardian peut mettre en quarantaine seul, uniquement pour une menace très fiable et réversible.")),
            3 => (Loc.T("Autonomie bornée"), Loc.T("Guardian peut agir seul dans une liste d'actions réversibles, avec preuve indépendante.")),
            _ => (Loc.T("Inconnu"), string.Empty),
        };

        PolicyTitle = $"{Loc.T("Niveau d'autonomie :")} L{p.AutonomyLevel} - {name}";
        PolicyDescription = description;

        if (p.CircuitBreakerOpen)
        {
            GuardrailState = ProtectionState.Stopped;
            GuardrailText = Loc.T("Garde-fou déclenché : les actions automatiques sont suspendues.");
        }
        else
        {
            GuardrailState = ProtectionState.Healthy;
            GuardrailText = string.Format(
                Loc.T("Garde-fou actif : {0} action(s) automatique(s) sur {1} autorisées par {2} s."),
                p.ActionsInWindow, p.MaxActionsPerWindow, p.WindowSeconds);
        }

        PolicyStats = string.Format(
            Loc.T("{0} décision(s) évaluée(s), {1} refusée(s), {2} limitée(s)."),
            p.Evaluations, p.Denied, p.RateLimited);
        HasPolicy = true;
    }

    private static string Format(DateTime? d) =>
        d is null ? Loc.T("inconnue") : d.Value.Date == DateTime.Today ? $"{Loc.T("aujourd'hui à")} {d:HH:mm}" : $"{d:dd/MM/yyyy HH:mm}";
}

public sealed record EngineRow(string Name, ProtectionState State)
{
    public string Label => State switch
    {
        ProtectionState.Healthy => Loc.T("Active"),
        ProtectionState.Degraded => Loc.T("Dégradée"),
        ProtectionState.OutOfDate => Loc.T("Obsolète"),
        ProtectionState.Stopped => Loc.T("Arrêtée"),
        _ => Loc.T("Inconnue"),
    };
}
