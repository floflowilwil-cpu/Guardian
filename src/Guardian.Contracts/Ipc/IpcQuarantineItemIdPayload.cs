namespace Guardian.Contracts.Ipc;

/// <summary>
/// Charge utile typée identifiant un élément de quarantaine pour restauration ou suppression définitive.
/// </summary>
/// <param name="ItemId">Identifiant unique de l'élément en quarantaine.</param>
/// <param name="DestinationPath">Chemin de destination optionnel lors d'une restauration.</param>
public sealed record IpcQuarantineItemIdPayload(
    Guid ItemId,
    string? DestinationPath = null);
