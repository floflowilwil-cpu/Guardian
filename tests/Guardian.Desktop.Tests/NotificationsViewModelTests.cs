using Guardian.Contracts.Common;
using Guardian.Core.Notifications;
using Guardian.Desktop.Models;
using Guardian.Desktop.ViewModels;

namespace Guardian.Desktop.Tests;

public sealed class NotificationsViewModelTests
{
    private static GuardianSnapshot Snapshot(ProtectionState state, params ThreatItem[] threats) =>
        Snapshot(state, true, threats);

    private static GuardianSnapshot Snapshot(ProtectionState state, bool definitionsUpToDate, params ThreatItem[] threats) => new(
        state, true, definitionsUpToDate, true,
        Array.Empty<EngineStatus>(), threats, 0,
        Array.Empty<QuarantineItem>(), 0, 0, 0,
        Array.Empty<NetworkDestination>(), null);

    private static ThreatItem Threat(string name, RiskLevel risk = RiskLevel.High) =>
        new(Guid.NewGuid(), name, risk, DateTime.Now, @"C:\Temp\x.exe", string.Empty);

    [Fact]
    public void UnknownSnapshot_PublishesNothing()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());

        vm.Apply(Snapshot(ProtectionState.Unknown));

        Assert.Empty(vm.Items);
    }

    [Fact]
    public void FirstHealthySnapshot_IsABaseline_NoNotification()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());

        vm.Apply(Snapshot(ProtectionState.Healthy));

        Assert.Empty(vm.Items);
    }

    [Fact]
    public void ServiceStopping_PublishesACriticalNotification()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());
        vm.Apply(Snapshot(ProtectionState.Healthy));

        vm.Apply(Snapshot(ProtectionState.Stopped));

        var item = Assert.Single(vm.Items);
        Assert.Equal(EventSeverity.Critical, item.Severity);
        Assert.Equal(1, vm.UnreadCount);
    }

    [Fact]
    public void NewThreat_IsNotifiedOnce()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());
        vm.Apply(Snapshot(ProtectionState.Healthy));
        var threat = Threat("Trojan.Test");

        vm.Apply(Snapshot(ProtectionState.Healthy, threat));
        vm.Apply(Snapshot(ProtectionState.Healthy, threat));

        var item = Assert.Single(vm.Items);
        Assert.Equal(EventSeverity.High, item.Severity);
        Assert.Equal("Trojan.Test", item.Message);
    }

    [Fact]
    public void ThreatsAlreadyPresentAtStartup_AreSummarizedInASingleNotification()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());

        vm.Apply(Snapshot(ProtectionState.Healthy, Threat("A"), Threat("B"), Threat("C")));

        Assert.Single(vm.Items);
    }

    [Fact]
    public void MarkAllRead_ResetsTheUnreadCounter_AndClearEmptiesTheList()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());
        vm.Apply(Snapshot(ProtectionState.Healthy));
        vm.Apply(Snapshot(ProtectionState.Stopped));
        vm.Apply(Snapshot(ProtectionState.Healthy));
        Assert.Equal(2, vm.Items.Count(i => i.IsUnread));

        vm.MarkAllReadCommand.Execute(null);
        Assert.Equal(0, vm.UnreadCount);

        vm.ClearCommand.Execute(null);
        Assert.Empty(vm.Items);
        Assert.False(vm.HasItems);
    }

    [Fact]
    public void OutdatedDefinitionsAtStartup_ArePublishedOnce()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());

        vm.Apply(Snapshot(ProtectionState.Healthy, definitionsUpToDate: false));
        vm.Apply(Snapshot(ProtectionState.Healthy, definitionsUpToDate: false));

        var item = Assert.Single(vm.Items);
        Assert.Equal(EventSeverity.Medium, item.Severity);
    }

    [Fact]
    public void DefinitionsBecomingOutdated_ArePublished_ButNotWhenStateIsAlreadyOutOfDate()
    {
        var vm = new NotificationsViewModel(new InMemoryNotificationService());
        vm.Apply(Snapshot(ProtectionState.Healthy));

        vm.Apply(Snapshot(ProtectionState.OutOfDate, definitionsUpToDate: false));

        // Un seul message : celui du changement d'état, pas un doublon « définitions ».
        Assert.Single(vm.Items);
    }
}
