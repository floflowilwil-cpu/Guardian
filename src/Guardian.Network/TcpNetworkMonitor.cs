using System.Net.NetworkInformation;
using Guardian.Contracts.Common;
using Guardian.Contracts.Network;

namespace Guardian.Network;

/// <summary>
/// Inventorie les connexions TCP actives à partir de la table réseau Windows.
/// L'association processus et la réputation ne sont pas simulées lorsqu'elles ne sont pas disponibles.
/// </summary>
public sealed class TcpNetworkMonitor : INetworkMonitor
{
    private const int MaximumRecentEvents = 200;
    private readonly object _gate = new();
    private readonly Queue<NetworkEventDto> _recentEvents = new();
    private readonly HashSet<string> _observedConnections = new(StringComparer.OrdinalIgnoreCase);

    public event EventHandler<NetworkEventDto>? EventDetected;

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<NetworkConnectionDto>> GetActiveConnectionsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var now = DateTimeOffset.UtcNow;
        var connections = IPGlobalProperties.GetIPGlobalProperties()
            .GetActiveTcpConnections()
            .Select(connection => new NetworkConnectionDto(
                Guid.NewGuid(),
                now,
                NetworkProtocol.Tcp,
                NetworkDirection.Unknown,
                connection.LocalEndPoint.Address.ToString(),
                connection.LocalEndPoint.Port,
                connection.RemoteEndPoint.Address.ToString(),
                connection.RemoteEndPoint.Port,
                connection.State.ToString(),
                null,
                null,
                null,
                null,
                null,
                FeatureAvailabilityStatus.Degraded))
            .OrderBy(connection => connection.RemoteAddress, StringComparer.OrdinalIgnoreCase)
            .ThenBy(connection => connection.RemotePort)
            .ToArray();

        PublishNewConnectionEvents(connections, now);
        return Task.FromResult<IReadOnlyList<NetworkConnectionDto>>(connections);
    }

    public Task<IReadOnlyList<NetworkEventDto>> GetRecentEventsAsync(int maxCount = 100, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<NetworkEventDto>>(
                _recentEvents.Take(Math.Clamp(maxCount, 0, MaximumRecentEvents)).ToArray());
        }
    }

    public Task<FirewallStatusDto> GetFirewallStatusAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(new FirewallStatusDto(
            DateTimeOffset.UtcNow,
            FeatureAvailabilityStatus.Unavailable,
            [],
            ["La lecture des profils du pare-feu n'est pas configurée sur cet hôte."]));
    }

    public Task<IReadOnlyList<FirewallRuleDto>> GetManagedFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<FirewallRuleDto>>([]);
    }

    public Task<FirewallRuleResultDto> ApplyTemporaryBlockAsync(TemporaryBlockRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(UnavailableRuleOperation());
    }

    public Task<FirewallRuleResultDto> RemoveManagedRuleAsync(Guid ruleId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(UnavailableRuleOperation());
    }

    private void PublishNewConnectionEvents(IEnumerable<NetworkConnectionDto> connections, DateTimeOffset now)
    {
        List<NetworkEventDto> published = [];
        lock (_gate)
        {
            var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var connection in connections)
            {
                var key = $"{connection.LocalAddress}:{connection.LocalPort}|{connection.RemoteAddress}:{connection.RemotePort}|{connection.State}";
                current.Add(key);
                if (_observedConnections.Contains(key))
                {
                    continue;
                }

                var evt = new NetworkEventDto(
                    Guid.NewGuid(), now, NetworkEventKind.ConnectionObserved, EventSeverity.Info,
                    connection, null, null,
                    new NetworkReputationDto(NetworkReputation.Unknown, null, "NoConfiguredReputationSource"),
                    NetworkDecision.None, null,
                    "Connexion TCP active observée; réputation et attribution du processus non évaluées.",
                    new Dictionary<string, string> { ["State"] = connection.State });
                _recentEvents.Enqueue(evt);
                published.Add(evt);
            }

            _observedConnections.Clear();
            foreach (var key in current)
            {
                _observedConnections.Add(key);
            }

            while (_recentEvents.Count > MaximumRecentEvents)
            {
                _recentEvents.Dequeue();
            }
        }

        foreach (var evt in published)
        {
            EventDetected?.Invoke(this, evt);
        }
    }

    private static FirewallRuleResultDto UnavailableRuleOperation() => new(
        false,
        null,
        new DiagnosticErrorDto(
            "network_firewall_unavailable",
            "Les opérations pare-feu ne sont pas configurées; aucune règle n'a été modifiée.",
            DateTimeOffset.UtcNow,
            IsRecoverable: true));
}
