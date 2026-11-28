namespace Guardian.Contracts.Ipc;

/// <summary>
/// Charge utile typée pour interroger l'assistant IA défensif local via le canal IPC.
/// </summary>
/// <param name="Query">Question posée par l'opérateur à l'assistant local.</param>
/// <param name="SessionId">Identifiant de session conversationnelle optionnel.</param>
/// <param name="IncludeRecentSignals">Indique si le service doit joindre les signaux système récents pertinents.</param>
public sealed record IpcAskAssistantPayload(
    string Query,
    string? SessionId = null,
    bool IncludeRecentSignals = true);
