namespace Guardian.Contracts.Ipc;

/// <summary>
/// Charge utile typée pour placer un fichier suspect en quarantaine via le canal IPC.
/// </summary>
/// <param name="FilePath">Chemin complet du fichier à isoler.</param>
/// <param name="Reason">Motif technique de mise en quarantaine.</param>
/// <param name="DetectionEngine">Nom du moteur à l'origine de la détection (ex. <c>Guardian.Scanner</c>).</param>
/// <param name="ThreatName">Nom de la menace identifiée, le cas échéant.</param>
public sealed record IpcQuarantineFilePayload(
    string FilePath,
    string Reason,
    string DetectionEngine = "Guardian.Service",
    string? ThreatName = null);
