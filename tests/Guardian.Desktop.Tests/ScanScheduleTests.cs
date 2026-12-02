using System.IO;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;

namespace Guardian.Desktop.Tests;

public sealed class ScanScheduleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "guardian-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private static ScanSchedule Daily(DateTime reference, int hour = 12) =>
        new(true, ScheduleFrequency.Daily, new TimeOnly(hour, 0), DayOfWeek.Monday, ScanKind.Quick, reference);

    [Fact]
    public void NextRun_WhenDisabled_IsNull()
    {
        var schedule = Daily(new DateTime(2026, 11, 28, 10, 0, 0)) with { Enabled = false };

        Assert.Null(schedule.NextRun());
    }

    [Fact]
    public void NextRun_Daily_BeforeTime_IsSameDay()
    {
        var schedule = Daily(new DateTime(2026, 11, 28, 10, 0, 0));

        Assert.Equal(new DateTime(2026, 11, 28, 12, 0, 0), schedule.NextRun());
    }

    [Fact]
    public void NextRun_Daily_AfterTime_IsNextDay()
    {
        var schedule = Daily(new DateTime(2026, 11, 28, 13, 0, 0));

        Assert.Equal(new DateTime(2026, 11, 29, 12, 0, 0), schedule.NextRun());
    }

    [Fact]
    public void NextRun_Weekly_FindsTheNextChosenDay()
    {
        // Le 28/11/2026 est un samedi : le prochain lundi est le 30/11.
        var schedule = new ScanSchedule(true, ScheduleFrequency.Weekly, new TimeOnly(8, 0), DayOfWeek.Monday,
            ScanKind.Full, new DateTime(2026, 11, 28, 15, 0, 0));

        Assert.Equal(new DateTime(2026, 11, 30, 8, 0, 0), schedule.NextRun());
    }

    [Fact]
    public void NextRun_Weekly_SameDayAfterTime_WaitsOneWeek()
    {
        var schedule = new ScanSchedule(true, ScheduleFrequency.Weekly, new TimeOnly(8, 0), DayOfWeek.Monday,
            ScanKind.Quick, new DateTime(2026, 11, 30, 9, 0, 0));

        Assert.Equal(new DateTime(2026, 12, 7, 8, 0, 0), schedule.NextRun());
    }

    [Fact]
    public void Scheduler_FiresOnceWhenDue_ThenWaitsForTheNextOccurrence()
    {
        var store = new ScheduleStore(Path.Combine(_dir, "schedule.json"));
        store.Save(Daily(new DateTime(2026, 11, 28, 10, 0, 0)));
        var now = new DateTime(2026, 11, 28, 12, 1, 0);
        var fired = new List<ScanKind>();
        var scheduler = new ScanScheduler(store, () => false, fired.Add, () => now);

        Assert.True(scheduler.Tick());
        Assert.False(scheduler.Tick());

        Assert.Equal(new[] { ScanKind.Quick }, fired.ToArray());
        Assert.Equal(new DateTime(2026, 11, 29, 12, 0, 0), store.Current.NextRun());
    }

    [Fact]
    public void Scheduler_DoesNothingBeforeTheDueTime()
    {
        var store = new ScheduleStore(Path.Combine(_dir, "schedule.json"));
        store.Save(Daily(new DateTime(2026, 11, 28, 10, 0, 0)));
        var fired = new List<ScanKind>();
        var scheduler = new ScanScheduler(store, () => false, fired.Add, () => new DateTime(2026, 11, 28, 11, 59, 0));

        Assert.False(scheduler.Tick());
        Assert.Empty(fired);
    }

    [Fact]
    public void Scheduler_DoesNotDoubleUpWhileAScanIsRunning()
    {
        var store = new ScheduleStore(Path.Combine(_dir, "schedule.json"));
        store.Save(Daily(new DateTime(2026, 11, 28, 10, 0, 0)));
        var busy = true;
        var fired = new List<ScanKind>();
        var scheduler = new ScanScheduler(store, () => busy, fired.Add, () => new DateTime(2026, 11, 28, 12, 5, 0));

        Assert.False(scheduler.Tick());
        busy = false;
        Assert.True(scheduler.Tick());

        Assert.Single(fired);
    }

    [Fact]
    public void Store_PersistsTheSchedule()
    {
        var file = Path.Combine(_dir, "schedule.json");
        var schedule = new ScanSchedule(true, ScheduleFrequency.Weekly, new TimeOnly(18, 30), DayOfWeek.Friday,
            ScanKind.Full, new DateTime(2026, 11, 28, 10, 0, 0));
        new ScheduleStore(file).Save(schedule);

        var reloaded = new ScheduleStore(file).Current;

        Assert.Equal(schedule, reloaded);
    }
}
