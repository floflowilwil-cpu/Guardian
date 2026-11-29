using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows.Threading;
using Guardian.Desktop.Models;

namespace Guardian.Desktop.Infrastructure;

public enum ScheduleFrequency
{
    Daily,
    Weekly,
}

/// <summary>
/// Planification d'une analyse récurrente (quotidienne ou hebdomadaire). <paramref name="ReferenceTime"/> est
/// l'instant à partir duquel on calcule la prochaine exécution : dernier lancement, ou dernière modification.
/// </summary>
public sealed record ScanSchedule(
    bool Enabled,
    ScheduleFrequency Frequency,
    TimeOnly Time,
    DayOfWeek Day,
    ScanKind Kind,
    DateTime ReferenceTime)
{
    public static ScanSchedule Default => new(
        false, ScheduleFrequency.Daily, new TimeOnly(12, 0), DayOfWeek.Monday, ScanKind.Quick, DateTime.Now);

    /// <summary>Prochaine exécution (strictement après la référence), ou null si la planification est désactivée.</summary>
    public DateTime? NextRun()
    {
        if (!Enabled)
        {
            return null;
        }

        var candidate = ReferenceTime.Date + Time.ToTimeSpan();
        if (Frequency == ScheduleFrequency.Weekly)
        {
            var delta = (((int)Day - (int)candidate.DayOfWeek) + 7) % 7;
            candidate = candidate.AddDays(delta);
        }

        if (candidate <= ReferenceTime)
        {
            candidate = candidate.AddDays(Frequency == ScheduleFrequency.Weekly ? 7 : 1);
        }

        return candidate;
    }
}

/// <summary>Planification conservée dans %LocalAppData%\Guardian\scan-schedule.json.</summary>
public sealed class ScheduleStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly object _gate = new();
    private readonly string _file;
    private ScanSchedule _current;

    public ScheduleStore(string file)
    {
        _file = file;
        _current = Load();
    }

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Guardian", "scan-schedule.json");

    public static ScheduleStore Default { get; } = new(DefaultPath);

    public event Action? Changed;

    public ScanSchedule Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    public void Save(ScanSchedule schedule)
    {
        lock (_gate)
        {
            _current = schedule;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
                File.WriteAllText(_file, JsonSerializer.Serialize(schedule, JsonOptions));
            }
            catch (Exception ex)
            {
                AppLog.Write(ex, "Écriture de la planification");
            }
        }

        Changed?.Invoke();
    }

    private ScanSchedule Load()
    {
        try
        {
            if (File.Exists(_file))
            {
                return JsonSerializer.Deserialize<ScanSchedule>(File.ReadAllText(_file), JsonOptions) ?? ScanSchedule.Default;
            }
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Lecture de la planification");
        }

        return ScanSchedule.Default;
    }
}

/// <summary>
/// Déclenche l'analyse planifiée tant que l'application est ouverte (vérification toutes les 30 secondes).
/// Une analyse déjà en cours n'est jamais doublée : on réessaie au tick suivant.
/// </summary>
public sealed class ScanScheduler : IDisposable
{
    private readonly ScheduleStore _store;
    private readonly Func<bool> _isBusy;
    private readonly Action<ScanKind> _run;
    private readonly Func<DateTime> _clock;
    private DispatcherTimer? _timer;

    public ScanScheduler(ScheduleStore store, Func<bool> isBusy, Action<ScanKind> run, Func<DateTime>? clock = null)
    {
        _store = store;
        _isBusy = isBusy;
        _run = run;
        _clock = clock ?? (() => DateTime.Now);
    }

    public void Start()
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _timer.Tick += (_, _) =>
        {
            try { Tick(); }
            catch (Exception ex) { AppLog.Write(ex, "Analyse planifiée"); }
        };
        _timer.Start();
    }

    /// <summary>Lance l'analyse si l'échéance est passée et qu'aucune analyse n'est en cours. Retourne vrai si lancée.</summary>
    public bool Tick()
    {
        var schedule = _store.Current;
        var next = schedule.NextRun();
        var now = _clock();
        if (next is null || now < next || _isBusy())
        {
            return false;
        }

        _store.Save(schedule with { ReferenceTime = now });
        _run(schedule.Kind);
        return true;
    }

    public void Dispose() => _timer?.Stop();
}
