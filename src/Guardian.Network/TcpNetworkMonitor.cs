
using System.Net.NetworkInformation;
using Guardian.Contracts.Common;
using Guardian.Contracts.Network;

namespace Guardian.Network;

/// <summary>
/// Inventorie les connexions TCP actives à partir de la table réseau Windows.
/// Détecte périodiquement les nouvelles connexions.
/// L'association processus et la réputation ne sont pas simulées lorsqu'elles ne sont pas disponibles.
/// </summary>
public sealed class TcpNetworkMonitor : INetworkMonitor
{
    private const int MaximumRecentEvents = 200;
    private static readonly TimeSpan MonitoringInterval = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly Queue<NetworkEventDto> _recentEvents = new();
    private readonly HashSet<string> _observedConnections =
        new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _monitorCts;
    private Task? _monitorTask;

    public event EventHandler<NetworkEventDto>? EventDetected;

    /// <summary>
    /// Démarre la surveillance périodique des connexions TCP.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken);

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_monitorTask is not null)
            {
                return;
            }

            _monitorCts = new CancellationTokenSource();
            _monitorTask = MonitorLoopAsync(_monitorCts.Token);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Arrête proprement la surveillance périodique.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken);

        try
        {
            if (_monitorCts is null || _monitorTask is null)
            {
                return;
            }

            var cts = _monitorCts;
            var monitorTask = _monitorTask;

            cts.Cancel();

            try
            {
                await monitorTask.ConfigureAwait(false);
            }
            finally
            {
                cts.Dispose();
                _monitorCts = null;
                _monitorTask = null;
            }
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Boucle de surveillance automatique.
    /// Une erreur ponctuelle ne doit pas arrêter définitivement le moniteur.
    /// </summary>
    private async Task MonitorLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timer = new PeriodicTimer(MonitoringInterval);

            // Première observation immédiate au démarrage.
            await PollConnectionsSafelyAsync(cancellationToken);

            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                await PollConnectionsSafelyAsync(cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Annulation attendue lors de l'arrêt du moniteur.
        }
    }

    private async Task PollConnectionsSafelyAsync(CancellationToken cancellationToken)
    {
        try
        {
            await GetActiveConnectionsAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Arrêt normal du moniteur.
        }
        catch (Exception)
        {
            // Une erreur temporaire de lecture réseau ne doit pas
            // interrompre les prochaines tentatives de surveillance.
        }
    }

    /// <summary>
    /// Récupère les connexions TCP actuellement actives.
    /// </summary>
    public Task<IReadOnlyList<NetworkConnectionDto>> GetActiveConnectionsAsync(
        CancellationToken cancellationToken = default)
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
            .OrderBy(
                connection => connection.RemoteAddress,
                StringComparer.OrdinalIgnoreCase)
            .ThenBy(connection => connection.RemotePort)
            .ToArray();

        PublishNewConnectionEvents(connections, now);

        return Task.FromResult<IReadOnlyList<NetworkConnectionDto>>(connections);
    }

    /// <summary>
    /// Retourne les événements réseau les plus récents, du plus récent au plus ancien.
    /// </summary>
    public Task<IReadOnlyList<NetworkEventDto>> GetRecentEventsAsync(
        int maxCount = 100,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<NetworkEventDto>>(
                _recentEvents
                    .Reverse()
                    .Take(Math.Clamp(maxCount, 0, MaximumRecentEvents))
                    .ToArray());
        }
    }

    /// <summary>
    /// Retourne explicitement l'indisponibilité actuelle de la lecture du pare-feu.
    /// </summary>
    public Task<FirewallStatusDto> GetFirewallStatusAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(new FirewallStatusDto(
            DateTimeOffset.UtcNow,
            FeatureAvailabilityStatus.Unavailable,
            [],
            ["La lecture des profils du pare-feu n'est pas configurée sur cet hôte."]));
    }

    public Task<IReadOnlyList<FirewallRuleDto>> GetManagedFirewallRulesAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult<IReadOnlyList<FirewallRuleDto>>([]);
    }

    public Task<FirewallRuleResultDto> ApplyTemporaryBlockAsync(
        TemporaryBlockRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(UnavailableRuleOperation());
    }

    public Task<FirewallRuleResultDto> RemoveManagedRuleAsync(
        Guid ruleId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        return Task.FromResult(UnavailableRuleOperation());
    }

    /// <summary>
    /// Identifie les nouvelles connexions et publie les événements correspondants.
    /// </summary>
    private void PublishNewConnectionEvents(
        IEnumerable<NetworkConnectionDto> connections,
        DateTimeOffset now)
    {
        List<NetworkEventDto> published = [];

        lock (_gate)
        {
            var current = new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

            foreach (var connection in connections)
            {
                var key =
                    $"{connection.LocalAddress}:{connection.LocalPort}|" +
                    $"{connection.RemoteAddress}:{connection.RemotePort}|" +
                    connection.State;

                current.Add(key);

                if (_observedConnections.Contains(key))
                {
                    continue;
                }

                var evt = new NetworkEventDto(
                    Guid.NewGuid(),
                    now,
                    NetworkEventKind.ConnectionObserved,
                    EventSeverity.Info,
                    connection,
                    null,
                    null,
                    new NetworkReputationDto(
                        NetworkReputation.Unknown,
                        null,
                        "NoConfiguredReputationSource"),
                    NetworkDecision.None,
                    null,
                    "Connexion TCP active observée; réputation et attribution du processus non évaluées.",
                    new Dictionary<string, string>
                    {
                        ["State"] = connection.State
                    });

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

        // Les abonnés sont notifiés en dehors du verrou.
        var handlers = EventDetected;

        if (handlers is null)
        {
            return;
        }

        foreach (EventHandler<NetworkEventDto> handler
                 in handlers.GetInvocationList())
        {
            foreach (var evt in published)
            {
                try
                {
                    handler.Invoke(this, evt);
                }
                catch (Exception)
                {
                    // Un abonné défaillant ne doit pas bloquer
                    // les autres abonnés ni la surveillance.
                }
            }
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
