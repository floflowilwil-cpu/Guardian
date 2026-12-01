namespace Guardian.Contracts.Ipc;

/// <summary>Chemin du fichier à analyser par le modèle EMBER v2, sans action automatique.</summary>
public sealed record IpcAnalyzeEmberFilePayload(string FilePath);
