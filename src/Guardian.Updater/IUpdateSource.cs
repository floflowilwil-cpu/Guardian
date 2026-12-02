namespace Guardian.Updater;

/// <summary>
/// Définit une source permettant de récupérer les fichiers d'une mise à jour.
/// </summary>
public interface IUpdateSource
{
    Task<Stream> OpenManifestAsync(
        CancellationToken cancellationToken = default);

    Task<Stream> OpenManifestSignatureAsync(
        CancellationToken cancellationToken = default);

    Task<Stream> OpenComponentAsync(
        UpdateManifestComponent component,
        CancellationToken cancellationToken = default);
}