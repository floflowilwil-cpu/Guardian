using Guardian.Contracts.AI;
using Guardian.Contracts.AI.Models;

namespace Guardian.AI.Correlation;

/// <summary>
/// Moteur de corrélation multi-signaux (ISignalCorrelator).
/// Relie les événements épars (fichiers, processus, registre, réseau, mémoire) pour former un graphe causal
/// d'incident et une timeline forensique ordonnée.
/// </summary>
public sealed class ThreatCorrelator : ISignalCorrelator
{
    private static readonly string[] StrongEvidenceKeys =
    [
        "ProcessId", "ParentProcessId", "ProcessGuid", "Sha256", "FileHash"
    ];

    private static readonly string[] CorrelationEvidenceKeys =
    [
        "CorrelationId", "IncidentId", "RemoteEndpoint", "Endpoint"
    ];

    /// <inheritdoc />
    public Task<ThreatGraph> CorrelateSignalsAsync(
        IEnumerable<SecuritySignal> signals, 
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var signalList = signals.OrderBy(s => s.TimestampUtc).ToList();
        if (signalList.Count == 0)
        {
            return Task.FromResult(new ThreatGraph
            {
                IncidentId = Guid.NewGuid().ToString("N")[..8],
                Title = "Aucun signal à corréler",
                CompositeRiskScore = 0.0,
                Nodes = [],
                Edges = []
            });
        }

        var nodesDict = new Dictionary<string, ThreatGraphNode>();
        var edges = new List<ThreatGraphEdge>();
        double maxRisk = 0.0;
        string? rootCauseNodeId = null;

        foreach (var signal in signalList)
        {
            double signalRisk = signal.Severity switch
            {
                SignalSeverity.Critical => 95.0,
                SignalSeverity.High => 75.0,
                SignalSeverity.Medium => 45.0,
                SignalSeverity.Low => 20.0,
                _ => 5.0
            };

            if (signalRisk > maxRisk)
            {
                maxRisk = signalRisk;
            }

            string nodeId = $"{signal.Source}_{signal.EntityId}".ToLowerInvariant();
            if (!nodesDict.TryGetValue(nodeId, out var existingNode))
            {
                var newNode = new ThreatGraphNode
                {
                    NodeId = nodeId,
                    Label = $"{signal.Source}: {signal.EntityId}",
                    NodeType = signal.Source.ToString(),
                    RiskScore = signalRisk,
                    Properties = new Dictionary<string, string>(signal.Metadata)
                    {
                        ["Description"] = signal.Description,
                        ["FirstSeen"] = signal.TimestampUtc.ToString("o")
                    }
                };
                nodesDict[nodeId] = newNode;

                rootCauseNodeId ??= nodeId;
            }
            else
            {
                // Mettre à jour avec le score le plus sévère
                if (signalRisk > existingNode.RiskScore)
                {
                    nodesDict[nodeId] = existingNode with { RiskScore = signalRisk };
                }
            }
        }

        // Use explicit identifiers for semantic relations; otherwise preserve sequence as a
        // clearly low-confidence observation, never as a causal claim.
        var nodeList = nodesDict.Values.ToList();
        var edgeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < signalList.Count; i++)
        {
            for (int j = i + 1; j < signalList.Count; j++)
            {
                var earlier = signalList[i];
                var later = signalList[j];
                if (later.TimestampUtc - earlier.TimestampUtc > TimeSpan.FromHours(1))
                {
                    break;
                }

                if (!TryFindSharedEvidence(earlier, later, out var evidenceKey, out var confidence))
                {
                    continue;
                }

                var sourceId = $"{earlier.Source}_{earlier.EntityId}".ToLowerInvariant();
                var targetId = $"{later.Source}_{later.EntityId}".ToLowerInvariant();
                if (sourceId == targetId || !edgeKeys.Add($"{sourceId}->{targetId}"))
                {
                    continue;
                }

                edges.Add(new ThreatGraphEdge
                {
                    SourceNodeId = sourceId,
                    TargetNodeId = targetId,
                    RelationType = DescribeEvidenceRelation(evidenceKey),
                    Confidence = confidence,
                    TimestampUtc = later.TimestampUtc,
                    EvidenceKey = evidenceKey
                });
            }
        }

        for (int i = 0; i < signalList.Count - 1; i++)
        {
            var earlier = signalList[i];
            var later = signalList[i + 1];
            var sourceId = $"{earlier.Source}_{earlier.EntityId}".ToLowerInvariant();
            var targetId = $"{later.Source}_{later.EntityId}".ToLowerInvariant();
            if (sourceId == targetId || !edgeKeys.Add($"{sourceId}->{targetId}"))
            {
                continue;
            }

            edges.Add(new ThreatGraphEdge
            {
                SourceNodeId = sourceId,
                TargetNodeId = targetId,
                RelationType = "ObservedEarlierThan",
                Confidence = 0.2,
                TimestampUtc = later.TimestampUtc,
                EvidenceKey = "TimestampOrder"
            });
        }

        string incidentId = $"INC-{DateTime.UtcNow:yyyyMMdd}-{Guid.NewGuid().ToString("N")[..6]}";
        string title = $"Corrélation multi-signaux : {signalList.Count} événements ({maxRisk:F0}% risque)";

        var graph = new ThreatGraph
        {
            IncidentId = incidentId,
            Title = title,
            CompositeRiskScore = maxRisk,
            Nodes = nodeList,
            Edges = edges,
            RootCauseNodeId = rootCauseNodeId
        };

        return Task.FromResult(graph);
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<ThreatTimelineEntry>> GenerateTimelineAsync(
        ThreatGraph graph, 
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var timeline = new List<ThreatTimelineEntry>();

        foreach (var node in graph.Nodes)
        {
            DateTime timestamp = DateTime.UtcNow;
            if (node.Properties.TryGetValue("FirstSeen", out string? timeStr) &&
                DateTime.TryParse(timeStr, out var parsed))
            {
                timestamp = parsed;
            }

            bool isMilestone = node.RiskScore >= 70.0 || node.NodeId == graph.RootCauseNodeId;
            var severity = node.RiskScore switch
            {
                >= 90.0 => SignalSeverity.Critical,
                >= 70.0 => SignalSeverity.High,
                >= 40.0 => SignalSeverity.Medium,
                >= 20.0 => SignalSeverity.Low,
                _ => SignalSeverity.Informational
            };

            Enum.TryParse<SignalSource>(node.NodeType, true, out var source);

            timeline.Add(new ThreatTimelineEntry
            {
                EventId = $"EVT-{Guid.NewGuid().ToString("N")[..6]}",
                TimestampUtc = timestamp,
                Source = source,
                Severity = severity,
                Description = node.Properties.GetValueOrDefault("Description", node.Label),
                IsMilestone = isMilestone,
                RelatedNodeIds = [node.NodeId]
            });
        }

        return Task.FromResult<IReadOnlyList<ThreatTimelineEntry>>(
            timeline.OrderBy(e => e.TimestampUtc).ToList()
        );
    }

    private static bool TryFindSharedEvidence(
        SecuritySignal first,
        SecuritySignal second,
        out string evidenceKey,
        out double confidence)
    {
        if (first.Source != second.Source &&
            string.Equals(first.EntityId, second.EntityId, StringComparison.OrdinalIgnoreCase))
        {
            evidenceKey = "EntityId";
            confidence = 0.95;
            return true;
        }

        foreach (var key in StrongEvidenceKeys)
        {
            if (HasSameMetadataValue(first, second, key))
            {
                evidenceKey = key;
                confidence = 0.9;
                return true;
            }
        }

        foreach (var key in CorrelationEvidenceKeys)
        {
            if (HasSameMetadataValue(first, second, key))
            {
                evidenceKey = key;
                confidence = key is "CorrelationId" or "IncidentId" ? 0.7 : 0.75;
                return true;
            }
        }

        evidenceKey = string.Empty;
        confidence = 0;
        return false;
    }

    private static bool HasSameMetadataValue(SecuritySignal first, SecuritySignal second, string key) =>
        first.Metadata.TryGetValue(key, out var firstValue) &&
        second.Metadata.TryGetValue(key, out var secondValue) &&
        !string.IsNullOrWhiteSpace(firstValue) &&
        string.Equals(firstValue.Trim(), secondValue?.Trim(), StringComparison.OrdinalIgnoreCase);

    private static string DescribeEvidenceRelation(string evidenceKey)
    {
        return evidenceKey switch
        {
            "EntityId" => "SameEntity",
            "ProcessId" or "ProcessGuid" => "AssociatedWithSameProcess",
            "ParentProcessId" => "RelatedByParentProcess",
            "Sha256" or "FileHash" => "SameFileHash",
            "RemoteEndpoint" or "Endpoint" => "SharesRemoteEndpoint",
            "CorrelationId" or "IncidentId" => "CorrelatedWith",
            _ => "CorrelatedWith"
        };
    }
}
