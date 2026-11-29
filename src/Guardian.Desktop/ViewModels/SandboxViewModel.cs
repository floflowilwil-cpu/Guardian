using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Windows.Input;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Sandbox;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using Microsoft.Win32;

namespace Guardian.Desktop.ViewModels;

public sealed record SandboxLimitRow(string Label, string Value);

public sealed record SandboxObservationRow(string Kind, string Description, StatusTone Tone);

/// <summary>
/// Écran Sandbox : disponibilité de l'analyse dynamique, limites appliquées et résultat d'une analyse.
/// L'interface ne fait que demander l'analyse à <see cref="ISandboxOrchestrator"/> : elle n'ouvre ni n'exécute jamais le fichier.
/// </summary>
public sealed class SandboxViewModel : ObservableObject, IPage
{
    private readonly ISandboxOrchestrator _orchestrator;
    private bool _isAvailable;
    private string _statusMessage = string.Empty;
    private StatusTone _tone = StatusTone.Neutral;
    private string? _selectedFile;
    private bool _isBusy;
    private bool _hasResult;
    private string _resultStatus = string.Empty;
    private string _resultVerdict = string.Empty;
    private string _resultSummary = string.Empty;

    public SandboxViewModel(ISandboxOrchestrator orchestrator)
    {
        _orchestrator = orchestrator;
        PickFileCommand = new RelayCommand(PickFile, () => !IsBusy);
        AnalyzeCommand = new AsyncRelayCommand(AnalyzeAsync, () => SelectedFile is not null && !IsBusy);
        BuildLimits();
        Loc.LanguageChanged += () =>
        {
            BuildLimits();
            Raise(nameof(StatusTitle));
            Raise(nameof(SelectedFileLabel));
        };
        _ = RefreshAvailabilityAsync();
    }

    public ICommand PickFileCommand { get; }

    public ICommand AnalyzeCommand { get; }

    public ObservableCollection<SandboxLimitRow> Limits { get; } = new();

    public ObservableCollection<SandboxObservationRow> Observations { get; } = new();

    public bool IsAvailable { get => _isAvailable; private set { if (Set(ref _isAvailable, value)) { Raise(nameof(StatusTitle)); } } }

    public string StatusTitle => IsAvailable ? Loc.T("Sandbox disponible") : Loc.T("Sandbox indisponible");

    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }

    public StatusTone Tone { get => _tone; private set => Set(ref _tone, value); }

    public string? SelectedFile
    {
        get => _selectedFile;
        private set
        {
            if (Set(ref _selectedFile, value))
            {
                Raise(nameof(SelectedFileLabel));
            }
        }
    }

    public string SelectedFileLabel => SelectedFile is null ? Loc.T("Aucun fichier choisi") : Path.GetFileName(SelectedFile);

    public bool IsBusy { get => _isBusy; private set => Set(ref _isBusy, value); }

    public bool HasResult { get => _hasResult; private set => Set(ref _hasResult, value); }

    public string ResultStatus { get => _resultStatus; private set => Set(ref _resultStatus, value); }

    public string ResultVerdict { get => _resultVerdict; private set => Set(ref _resultVerdict, value); }

    public string ResultSummary { get => _resultSummary; private set => Set(ref _resultSummary, value); }

    public void Apply(GuardianSnapshot snapshot)
    {
    }

    private void BuildLimits()
    {
        var l = SandboxLimits.Default;
        Limits.Clear();
        Limits.Add(new SandboxLimitRow(Loc.T("Durée maximale"), string.Format(CultureInfo.CurrentCulture, Loc.T("{0} min"), (int)l.Timeout.TotalMinutes)));
        Limits.Add(new SandboxLimitRow(Loc.T("Mémoire"), l.MaxMemoryMegabytes.ToString("N0", CultureInfo.CurrentCulture) + " " + Loc.T("Mo")));
        Limits.Add(new SandboxLimitRow(Loc.T("Cœurs processeur"), l.MaxCpuCores.ToString(CultureInfo.CurrentCulture)));
        Limits.Add(new SandboxLimitRow(Loc.T("Disque"), l.MaxDiskMegabytes.ToString("N0", CultureInfo.CurrentCulture) + " " + Loc.T("Mo")));
        Limits.Add(new SandboxLimitRow(Loc.T("Processus"), l.MaxProcesses.ToString(CultureInfo.CurrentCulture)));
        Limits.Add(new SandboxLimitRow(Loc.T("Réseau"), l.Network == SandboxNetworkMode.Disabled ? Loc.T("Désactivé") : Loc.T("Simulé")));
    }

    private async Task RefreshAvailabilityAsync()
    {
        try
        {
            var availability = await _orchestrator.GetAvailabilityAsync();
            IsAvailable = availability.IsAvailable;
            StatusMessage = availability.Message;
            Tone = availability.IsAvailable ? StatusTone.Good : StatusTone.Warning;
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Disponibilité de la sandbox");
            IsAvailable = false;
            StatusMessage = Loc.T("État de la sandbox inconnu.");
            Tone = StatusTone.Bad;
        }
    }

    private void PickFile()
    {
        var dialog = new OpenFileDialog { Title = Loc.T("Fichier à analyser dans la sandbox") };
        if (dialog.ShowDialog() == true)
        {
            SelectedFile = dialog.FileName;
            HasResult = false;
        }
    }

    private async Task AnalyzeAsync()
    {
        if (SelectedFile is null)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var result = await _orchestrator.AnalyzeAsync(new SandboxAnalysisRequest { FilePath = SelectedFile });
            ResultStatus = result.Status switch
            {
                SandboxRunStatus.Completed => Loc.T("Analyse terminée"),
                SandboxRunStatus.TimedOut => Loc.T("Délai dépassé"),
                SandboxRunStatus.Canceled => Loc.T("Analyse annulée"),
                SandboxRunStatus.Failed => Loc.T("Analyse échouée"),
                _ => Loc.T("Sandbox indisponible"),
            };
            ResultVerdict = result.Verdict switch
            {
                ThreatVerdict.Clean => Loc.T("Aucun comportement dangereux observé"),
                ThreatVerdict.Suspicious => Loc.T("Comportement suspect"),
                ThreatVerdict.Malicious => Loc.T("Comportement malveillant"),
                _ => Loc.T("Verdict non concluant"),
            };
            ResultSummary = result.Summary;
            Observations.Clear();
            foreach (var o in result.Observations)
            {
                Observations.Add(new SandboxObservationRow(o.Kind, o.Description, ToTone(o.Severity)));
            }

            HasResult = true;
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Analyse sandbox");
            ResultStatus = Loc.T("Analyse échouée");
            ResultVerdict = Loc.T("Verdict non concluant");
            ResultSummary = Loc.T("L'analyse n'a pas pu être lancée.");
            Observations.Clear();
            HasResult = true;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static StatusTone ToTone(SignalSeverity severity) => severity switch
    {
        SignalSeverity.Critical or SignalSeverity.High => StatusTone.Bad,
        SignalSeverity.Medium => StatusTone.Warning,
        _ => StatusTone.Neutral,
    };
}
