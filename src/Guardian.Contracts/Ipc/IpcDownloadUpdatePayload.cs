using Guardian.Contracts.Updates;

namespace Guardian.Contracts.Ipc;

/// <summary>Identifie un composant publié dans le manifeste signé; aucun chemin de destination n'est accepté du client.</summary>
public sealed record IpcDownloadUpdatePayload(UpdateComponentKind Kind, string Name, string Version);
