using Guardian.Contracts.Common;
using Guardian.Contracts.Notifications;
using Guardian.Desktop.Infrastructure;
using Guardian.Desktop.Models;
using Guardian.Desktop.ViewModels;

namespace Guardian.Desktop.Tests;

public sealed class TimelineBuilderTests
{
    private static ScanRecord Scan(ScanOutcome outcome, int threats) =>
        new(Guid.NewGuid(), new DateTime(2026, 11, 29, 10, 0, 0), ScanKind.Quick, 12, 1500, 3, threats, outcome);

    [Theory]
    [InlineData(ScanOutcome.Completed, 0, StatusTone.Good)]
    [InlineData(ScanOutcome.Completed, 2, StatusTone.Bad)]
    [InlineData(ScanOutcome.Failed, 0, StatusTone.Bad)]
    [InlineData(ScanOutcome.Cancelled, 0, StatusTone.Warning)]
    public void FromScan_MapsOutcomeToTone(ScanOutcome outcome, int threats, StatusTone expected)
    {
        var entry = TimelineBuilder.FromScan(Scan(outcome, threats));

        Assert.Equal(TimelineKind.Scan, entry.Kind);
        Assert.Equal(expected, entry.Tone);
    }

    [Fact]
    public void FromThreat_NeverExposesTheFilePath()
    {
        var threat = new ThreatItem(Guid.NewGuid(), "Trojan.Test", RiskLevel.High, DateTime.Now, @"C:\Users\Azra\Secret\x.exe", string.Empty);

        var entry = TimelineBuilder.FromThreat(threat);

        Assert.DoesNotContain("Azra", entry.Title + entry.Detail);
        Assert.DoesNotContain(@"C:\", entry.Title + entry.Detail);
        Assert.Equal(StatusTone.Bad, entry.Tone);
    }

    [Fact]
    public void FromActivity_UsesFriendlyTitlesForKnownActions_AndNeverActorOrTarget()
    {
        var known = TimelineBuilder.FromActivity(new ActivityEvent(DateTime.Now, "Quarantine", "QuarantineFile", true));
        var unknown = TimelineBuilder.FromActivity(new ActivityEvent(DateTime.Now, "Policy", "Evaluate", false));

        Assert.Equal("Fichier mis en quarantaine", known.Title);
        Assert.Equal(StatusTone.Good, known.Tone);
        Assert.Equal("Policy — Evaluate", unknown.Title);
        Assert.Equal(StatusTone.Warning, unknown.Tone);
    }

    [Theory]
    [InlineData("Nouvelle menace détectée", true)]
    [InlineData("New threat detected", true)]
    [InlineData("Menaces en attente", true)]
    [InlineData("État de la protection", false)]
    public void IsThreatNotification_RecognizesBothLanguages(string title, bool expected)
    {
        Assert.Equal(expected, TimelineBuilder.IsThreatNotification(title));
    }

    [Fact]
    public void FromNotification_MapsSeverityToTone()
    {
        var dto = new NotificationDto(Guid.NewGuid(), DateTimeOffset.Now, EventSeverity.Critical, "Titre", "Message", "Guardian");

        var entry = TimelineBuilder.FromNotification(new NotificationItem(dto));

        Assert.Equal(TimelineKind.Alert, entry.Kind);
        Assert.Equal(StatusTone.Bad, entry.Tone);
    }

    [Fact]
    public void Merge_SortsNewestFirst_AndLimits()
    {
        var baseTime = new DateTime(2026, 11, 29, 8, 0, 0);
        var entries = Enumerable.Range(0, 5)
            .Select(i => new TimelineEntry(baseTime.AddHours(i), TimelineKind.Scan, "t" + i, string.Empty, StatusTone.Neutral))
            .ToList();

        var merged = TimelineBuilder.Merge(entries, maxCount: 3);

        Assert.Equal(new[] { "t4", "t3", "t2" }, merged.Select(e => e.Title).ToArray());
    }
}
