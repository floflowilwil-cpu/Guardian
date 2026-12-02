
using System.Net;
using System.Net.Sockets;
using Guardian.Contracts.Network;
using Guardian.Network;

namespace Guardian.UnitTests.Network;

public class TcpNetworkMonitorTests
{
    [Fact]
    public async Task StartStopLifecycle_ShouldBeIdempotent()
    {
        var monitor = new TcpNetworkMonitor();

        await monitor.StartAsync();
        await monitor.StartAsync();

        await monitor.StopAsync();
        await monitor.StopAsync();

        await monitor.StartAsync();
        await monitor.StopAsync();
    }

    [Fact]
    public async Task GetActiveConnectionsAsync_ShouldNotPublishDuplicateEvents()
    {
        var monitor = new TcpNetworkMonitor();

        var eventCount = 0;
        monitor.EventDetected += (_, _) => eventCount++;

        await monitor.GetActiveConnectionsAsync();
        var initialEventCount = eventCount;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        var endpoint = (IPEndPoint)listener.LocalEndpoint;

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, endpoint.Port);

        using var acceptedClient = await listener.AcceptTcpClientAsync();

        await monitor.GetActiveConnectionsAsync();
        var eventCountAfterDetection = eventCount;

        Assert.True(
            eventCountAfterDetection > initialEventCount,
            "Une nouvelle connexion TCP doit générer un événement.");

        await monitor.GetActiveConnectionsAsync();

        Assert.Equal(eventCountAfterDetection, eventCount);
    }

    [Fact]
    public async Task GetRecentEventsAsync_ShouldRespectRequestedMaximum()
    {
        var monitor = new TcpNetworkMonitor();

        var events = await monitor.GetRecentEventsAsync(0);
        Assert.Empty(events);

        var negativeCount = await monitor.GetRecentEventsAsync(-1);
        Assert.Empty(negativeCount);
    }

    [Fact]
    public async Task GetRecentEventsAsync_ShouldReturnNewestEventsFirst()
    {
        var monitor = new TcpNetworkMonitor();
        var detectedEvents = new List<NetworkEventDto>();

        monitor.EventDetected += (_, networkEvent) =>
            detectedEvents.Add(networkEvent);

        await monitor.GetActiveConnectionsAsync();

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        var endpoint = (IPEndPoint)listener.LocalEndpoint;

        using var firstClient = new TcpClient();
        await firstClient.ConnectAsync(IPAddress.Loopback, endpoint.Port);
        using var firstAccepted = await listener.AcceptTcpClientAsync();

        await monitor.GetActiveConnectionsAsync();

        Assert.NotEmpty(detectedEvents);
        var firstEvent = detectedEvents.Last();

        using var secondClient = new TcpClient();
        await secondClient.ConnectAsync(IPAddress.Loopback, endpoint.Port);
        using var secondAccepted = await listener.AcceptTcpClientAsync();

        await monitor.GetActiveConnectionsAsync();

        Assert.True(
            detectedEvents.Count >= 2,
            "Les deux connexions doivent générer des événements.");

        var secondEvent = detectedEvents.Last();

        var recentEvents = await monitor.GetRecentEventsAsync();
        var eventIds = recentEvents.Select(item => item.EventId).ToList();

        var firstIndex = eventIds.IndexOf(firstEvent.EventId);
        var secondIndex = eventIds.IndexOf(secondEvent.EventId);

        Assert.True(firstIndex >= 0, "Le premier événement doit être conservé.");
        Assert.True(secondIndex >= 0, "Le deuxième événement doit être conservé.");

        Assert.True(
            secondIndex < firstIndex,
            "L'événement le plus récent doit apparaître en premier.");
    }
}
