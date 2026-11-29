using Guardian.Contracts.Common;
using Guardian.Contracts.Notifications;
using Guardian.Core.Notifications;

namespace Guardian.UnitTests.Notifications;

public sealed class InMemoryNotificationServiceTests
{
    private static NotificationDto Make(string title, EventSeverity severity = EventSeverity.Info) =>
        new(Guid.NewGuid(), DateTimeOffset.UtcNow, severity, title, "message", "Guardian");

    [Fact]
    public async Task Publish_StoresMostRecentFirst()
    {
        var service = new InMemoryNotificationService();
        await service.PublishAsync(Make("première"));
        await service.PublishAsync(Make("seconde"));

        var items = await service.GetRecentAsync(10);

        Assert.Equal(new[] { "seconde", "première" }, items.Select(i => i.Title).ToArray());
    }

    [Fact]
    public async Task Publish_DropsOldestWhenCapacityIsExceeded()
    {
        var service = new InMemoryNotificationService(capacity: 2);
        await service.PublishAsync(Make("a"));
        await service.PublishAsync(Make("b"));
        await service.PublishAsync(Make("c"));

        var items = await service.GetRecentAsync(10);

        Assert.Equal(new[] { "c", "b" }, items.Select(i => i.Title).ToArray());
    }

    [Fact]
    public async Task Publish_RaisesNotificationPublished()
    {
        var service = new InMemoryNotificationService();
        NotificationDto? received = null;
        service.NotificationPublished += (_, n) => received = n;

        await service.PublishAsync(Make("alerte", EventSeverity.High));

        Assert.NotNull(received);
        Assert.Equal("alerte", received!.Title);
        Assert.Equal(EventSeverity.High, received.Severity);
    }

    [Fact]
    public async Task Publish_TruncatesOverlongTextAndTrims()
    {
        var service = new InMemoryNotificationService();
        var dto = new NotificationDto(
            Guid.NewGuid(), DateTimeOffset.UtcNow, EventSeverity.Info,
            "  " + new string('t', 300) + "  ", new string('m', 900), "Guardian");

        await service.PublishAsync(dto);
        var stored = (await service.GetRecentAsync(1)).Single();

        Assert.Equal(120, stored.Title.Length);
        Assert.Equal(500, stored.Message.Length);
    }

    [Fact]
    public async Task MarkAsRead_OnlyAffectsTheTargetedNotification()
    {
        var service = new InMemoryNotificationService();
        var first = Make("a");
        var second = Make("b");
        await service.PublishAsync(first);
        await service.PublishAsync(second);

        await service.MarkAsReadAsync(first.Id);
        var items = await service.GetRecentAsync(10);

        Assert.True(items.Single(i => i.Id == first.Id).IsRead);
        Assert.False(items.Single(i => i.Id == second.Id).IsRead);
    }

    [Fact]
    public async Task MarkAsRead_WithUnknownId_DoesNothing()
    {
        var service = new InMemoryNotificationService();
        await service.PublishAsync(Make("a"));

        await service.MarkAsReadAsync(Guid.NewGuid());

        Assert.False((await service.GetRecentAsync(10)).Single().IsRead);
    }

    [Fact]
    public async Task MarkAllAsRead_MarksEverything()
    {
        var service = new InMemoryNotificationService();
        await service.PublishAsync(Make("a"));
        await service.PublishAsync(Make("b"));

        await service.MarkAllAsReadAsync();

        Assert.All(await service.GetRecentAsync(10), n => Assert.True(n.IsRead));
    }

    [Fact]
    public async Task Clear_EmptiesTheHistory()
    {
        var service = new InMemoryNotificationService();
        await service.PublishAsync(Make("a"));

        await service.ClearAsync();

        Assert.Empty(await service.GetRecentAsync(10));
    }

    [Fact]
    public async Task Publish_WithCancelledToken_Throws()
    {
        var service = new InMemoryNotificationService();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => service.PublishAsync(Make("a"), cts.Token));
    }

    [Fact]
    public async Task Publish_WithNull_Throws()
    {
        var service = new InMemoryNotificationService();

        await Assert.ThrowsAsync<ArgumentNullException>(() => service.PublishAsync(null!));
    }

    [Fact]
    public void Constructor_WithInvalidCapacity_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryNotificationService(0));
    }

    [Fact]
    public async Task GetRecent_WithInvalidCount_Throws()
    {
        var service = new InMemoryNotificationService();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.GetRecentAsync(0));
    }
}
