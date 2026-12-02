namespace Guardian.Contracts.Notifications;

/// <summary>
/// Contrat du centre de notifications : publication, consultation et acquittement des notifications utilisateur.
/// </summary>
/// <remarks>
/// <para><b>But :</b> informer l'utilisateur des changements d'état de la protection et des menaces, sans jamais déclencher d'action.</para>
/// <para><b>Privilèges :</b> aucun privilège particulier ; une notification n'exécute et ne modifie rien.</para>
/// <para><b>Données sensibles :</b> les DTO ne transportent ni chemin de fichier privé, ni mot de passe, ni clé, ni frappe clavier.</para>
/// <para><b>Annulation et erreurs :</b> chaque méthode accepte un jeton d'annulation et lève <see cref="OperationCanceledException"/> s'il est annulé. Une notification nulle lève <see cref="ArgumentNullException"/>.</para>
/// <para><b>Rétention :</b> l'historique est borné ; les plus anciennes notifications sont supprimées en premier.</para>
/// <para><b>Mode silencieux :</b> il réduit l'affichage des notifications de faible gravité côté interface ; il ne désactive jamais une protection.</para>
/// </remarks>
public interface INotificationService
{
    /// <summary>
    /// Levé après chaque publication, sur le thread de l'appelant de <see cref="PublishAsync"/>.
    /// </summary>
    event EventHandler<NotificationDto>? NotificationPublished;

    /// <summary>
    /// Publie une notification.
    /// </summary>
    /// <param name="notification">Notification à publier.</param>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    Task PublishAsync(NotificationDto notification, CancellationToken cancellationToken = default);

    /// <summary>
    /// Retourne les notifications les plus récentes, de la plus récente à la plus ancienne.
    /// </summary>
    /// <param name="maxCount">Nombre maximal de notifications retournées (strictement positif).</param>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    Task<IReadOnlyList<NotificationDto>> GetRecentAsync(int maxCount, CancellationToken cancellationToken = default);

    /// <summary>
    /// Marque une notification comme lue (sans effet si elle n'existe plus).
    /// </summary>
    /// <param name="id">Identifiant de la notification.</param>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    Task MarkAsReadAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>
    /// Marque toutes les notifications comme lues.
    /// </summary>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    Task MarkAllAsReadAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Supprime toutes les notifications de l'historique.
    /// </summary>
    /// <param name="cancellationToken">Jeton d'annulation.</param>
    Task ClearAsync(CancellationToken cancellationToken = default);
}
