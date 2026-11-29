using Guardian.Contracts.Common;

namespace Guardian.Contracts.Notifications;

/// <summary>
/// Notification destinée à l'utilisateur (centre de notifications de l'interface).
/// </summary>
/// <param name="Id">Identifiant unique de la notification.</param>
/// <param name="CreatedAt">Date de création.</param>
/// <param name="Severity">Gravité normalisée ; le mode silencieux masque les niveaux inférieurs à <see cref="EventSeverity.Medium"/>.</param>
/// <param name="Title">Titre court (120 caractères maximum, tronqué sinon).</param>
/// <param name="Message">Message explicatif (500 caractères maximum, tronqué sinon). Ne contient aucun contenu privé.</param>
/// <param name="Source">Composant émetteur (par exemple « Guardian »).</param>
/// <param name="IsRead">Vrai si l'utilisateur a déjà consulté la notification.</param>
public sealed record NotificationDto(
    Guid Id,
    DateTimeOffset CreatedAt,
    EventSeverity Severity,
    string Title,
    string Message,
    string Source,
    bool IsRead = false);
