
using System.Net;
using System.Net.Sockets;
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

        // Le moniteur doit pouvoir redémarrer après son arrêt.
        await monitor.StartAsync();
        await monitor.StopAsync();
    }

    [Fact]
    public async Task GetActiveConnectionsAsync_ShouldNotPublishDuplicateEvents()
    {
        var monitor = new TcpNetworkMonitor();

        var eventCount = 0;
        monitor.EventDetected += (_, _) => eventCount++;

        // Première observation : capture de référence.
        await monitor.GetActiveConnectionsAsync();
        var initialEventCount = eventCount;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        var endpoint = (IPEndPoint)listener.LocalEndpoint;

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, endpoint.Port);

        using var acceptedClient = await listener.AcceptTcpClientAsync();

        // La nouvelle connexion doit être détectée.
        await monitor.GetActiveConnectionsAsync();

        var eventCountAfterDetection = eventCount;

        Assert.True(
            eventCountAfterDetection > initialEventCount,
            "Une nouvelle connexion TCP doit générer un événement.");

        // Une deuxième observation ne doit pas générer de doublon.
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
}
