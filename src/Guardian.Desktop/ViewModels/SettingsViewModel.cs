using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Input;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using Microsoft.Win32;

namespace Guardian.Desktop.ViewModels;

/// <summary>Ligne de la liste des dossiers exclus.</summary>
public sealed class ExclusionRow
{
    public ExclusionRow(ExclusionEntry entry)
    {
        Path = entry.Path;
        AddedText = entry.AddedAt.ToString("dd/MM/yyyy", CultureInfo.CurrentCulture);
    }

    public string Path { get; }

    public string AddedText { get; }
}

public sealed class SettingsViewModel : ObservableObject, IPage
{
    private readonly ExclusionStore _exclusions;
    private readonly ScheduleStore _schedule;
    private readonly bool _loading;

    private int _themeIndex;
    private string _language = "Français";
    private bool _silentMode;
    private bool _offlineMode;
    private string _enginesSummary = Loc.T("État des moteurs inconnu");
    private ProtectionState _enginesState = ProtectionState.Unknown;
    private string _exclusionMessage = string.Empty;

    private bool _scheduleEnabled;
    private int _frequencyIndex;
    private int _dayIndex;
    private int _hour;
    private int _minuteIndex;
    private int _kindIndex;

    public SettingsViewModel(ExclusionStore? exclusions = null, ScheduleStore? schedule = null)
    {
        _exclusions = exclusions ?? ExclusionStore.Default;
        _schedule = schedule ?? ScheduleStore.Default;

        _loading = true;
        var prefs = UiPreferences.Load();
        _themeIndex = (int)prefs.Theme;
        _language = prefs.Language;
        _silentMode = prefs.SilentMode;
        _offlineMode = prefs.OfflineMode;

        var current = _schedule.Current;
        _scheduleEnabled = current.Enabled;
        _frequencyIndex = current.Frequency == ScheduleFrequency.Weekly ? 1 : 0;
        _dayIndex = IndexFromDay(current.Day);
        _hour = current.Time.Hour;
        _minuteIndex = Math.Clamp(current.Time.Minute / 15, 0, 3);
        _kindIndex = current.Kind == ScanKind.Full ? 1 : 0;
        _loading = false;

        AddExclusionCommand = new RelayCommand(AddExclusion);
        RemoveExclusionCommand = new RelayCommand(p =>
        {
            if (p is ExclusionRow row)
            {
                _exclusions.Remove(row.Path);
                ExclusionMessage = string.Empty;
                RefreshExclusions();
            }
        });

        RefreshExclusions();
        Loc.LanguageChanged += () => Raise(nameof(NextRunText));
    }

    public IReadOnlyList<string> Languages { get; } = ["Français", "English"];

    public ObservableCollection<EngineRow> Engines { get; } = new();

    public ObservableCollection<ExclusionRow> Exclusions { get; } = new();

    public IReadOnlyList<string> Hours { get; } = Enumerable.Range(0, 24).Select(h => h.ToString("00", CultureInfo.InvariantCulture)).ToArray();

    public IReadOnlyList<string> Minutes { get; } = ["00", "15", "30", "45"];

    public ICommand AddExclusionCommand { get; }

    public ICommand RemoveExclusionCommand { get; }

    // 0 = Clair, 1 = Sombre, 2 = Automatique
    public int ThemeIndex
    {
        get => _themeIndex;
        set
        {
            if (Set(ref _themeIndex, value))
            {
                ThemeService.Apply((ThemeMode)value);
                Save();
            }
        }
    }

    public string Language
    {
        get => _language;
        set
        {
            if (Set(ref _language, value))
            {
                Loc.SetLanguage(value);
                Save();
            }
        }
    }

    // Le mode silencieux réduit les notifications sans désactiver les protections (doc §9).
    public bool SilentMode
    {
        get => _silentMode;
        set
        {
            if (Set(ref _silentMode, value))
            {
                Save();
            }
        }
    }

    public bool OfflineMode
    {
        get => _offlineMode;
        set
        {
            if (Set(ref _offlineMode, value))
            {
                Save();
            }
        }
    }

    public string EnginesSummary { get => _enginesSummary; private set => Set(ref _enginesSummary, value); }

    public ProtectionState EnginesState { get => _enginesState; private set => Set(ref _enginesState, value); }

    // ----- Exclusions -----

    public bool HasExclusions => Exclusions.Count > 0;

    public string ExclusionMessage { get => _exclusionMessage; private set => Set(ref _exclusionMessage, value); }

    // ----- Analyse planifiée -----

    public bool ScheduleEnabled
    {
        get => _scheduleEnabled;
        set
        {
            if (Set(ref _scheduleEnabled, value))
            {
                SaveSchedule();
            }
        }
    }

    // 0 = quotidienne, 1 = hebdomadaire
    public int ScheduleFrequencyIndex
    {
        get => _frequencyIndex;
        set
        {
            if (value >= 0 && Set(ref _frequencyIndex, value))
            {
                Raise(nameof(IsWeekly));
                SaveSchedule();
            }
        }
    }

    // 0 = lundi ... 6 = dimanche
    public int ScheduleDayIndex
    {
        get => _dayIndex;
        set
        {
            if (value >= 0 && Set(ref _dayIndex, value))
            {
                SaveSchedule();
            }
        }
    }

    public int ScheduleHour
    {
        get => _hour;
        set
        {
            if (value >= 0 && Set(ref _hour, value))
            {
                SaveSchedule();
            }
        }
    }

    public int ScheduleMinuteIndex
    {
        get => _minuteIndex;
        set
        {
            if (value >= 0 && Set(ref _minuteIndex, value))
            {
                SaveSchedule();
            }
        }
    }

    // 0 = analyse rapide, 1 = analyse complète
    public int ScheduleKindIndex
    {
        get => _kindIndex;
        set
        {
            if (value >= 0 && Set(ref _kindIndex, value))
            {
                SaveSchedule();
            }
        }
    }

    public bool IsWeekly => _frequencyIndex == 1;

    public string NextRunText
    {
        get
        {
            var next = _schedule.Current.NextRun();
            return next is null
                ? Loc.T("Aucune analyse planifiée.")
                : string.Format(CultureInfo.CurrentCulture, Loc.T("Prochaine analyse : {0}"), next.Value.ToString("dd/MM/yyyy HH:mm", CultureInfo.CurrentCulture));
        }
    }

    public void Apply(GuardianSnapshot s)
    {
        Engines.Clear();
        foreach (var e in s.Engines)
        {
            Engines.Add(new EngineRow(e.Name, e.State));
        }

        EnginesState = s.State;
        EnginesSummary = s.State switch
        {
            ProtectionState.Healthy => Loc.T("Tous les moteurs sont opérationnels"),
            ProtectionState.Degraded => Loc.T("Certains moteurs sont dégradés"),
            ProtectionState.OutOfDate => Loc.T("Des définitions sont obsolètes"),
            ProtectionState.Stopped => Loc.T("Le service Guardian est arrêté"),
            _ => Loc.T("État des moteurs inconnu"),
        };
    }

    private static DayOfWeek DayFromIndex(int index) => (DayOfWeek)((index + 1) % 7);

    private static int IndexFromDay(DayOfWeek day) => ((int)day + 6) % 7;

    private void AddExclusion()
    {
        var dialog = new OpenFolderDialog { Title = Loc.T("Dossier à exclure des analyses") };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        ExclusionMessage = _exclusions.Add(dialog.FolderName) switch
        {
            ExclusionAddResult.Added => Loc.T("Dossier exclu des analyses."),
            ExclusionAddResult.Duplicate => Loc.T("Ce dossier est déjà exclu."),
            ExclusionAddResult.TooBroad => Loc.T("Ce dossier est trop large ou protégé : exclusion refusée."),
            _ => Loc.T("Dossier invalide."),
        };
        RefreshExclusions();
    }

    private void RefreshExclusions()
    {
        Exclusions.Clear();
        foreach (var entry in _exclusions.Entries)
        {
            Exclusions.Add(new ExclusionRow(entry));
        }

        Raise(nameof(HasExclusions));
    }

    private void SaveSchedule()
    {
        if (_loading)
        {
            return;
        }

        _schedule.Save(new ScanSchedule(
            _scheduleEnabled,
            _frequencyIndex == 1 ? ScheduleFrequency.Weekly : ScheduleFrequency.Daily,
            new TimeOnly(Math.Clamp(_hour, 0, 23), _minuteIndex * 15),
            DayFromIndex(_dayIndex),
            _kindIndex == 1 ? ScanKind.Full : ScanKind.Quick,
            DateTime.Now));
        Raise(nameof(NextRunText));
    }

    private void Save() =>
        UiPreferences.Save(new UiPreferences((ThemeMode)ThemeIndex, Language, SilentMode, OfflineMode));
}
