using Guardian.Contracts.Common;

namespace Guardian.SystemMonitor.Sensors;

/// <summary>
/// Capteur ETW temps réel basé sur les API natives Windows (<c>advapi32.dll</c>),
/// avec repli transparent lorsque les privilèges d'élévation requis ne sont pas disponibles.
/// </summary>
public interface IWindowsEtwSessionSensor : IDisposable
{
    /// <summary>
    /// Nom canonique de la session ETW temps réel gérée par ce capteur.
    /// </summary>
    string SessionName { get; }

    /// <summary>
    /// Statut de disponibilité réel de la session ETW.
    /// </summary>
    FeatureAvailabilityStatus Availability { get; }

    /// <summary>
    /// Indique si une session ETW temps réel est actuellement ouverte et consomme des événements.
    /// </summary>
    bool IsSessionActive { get; }

    /// <summary>
    /// Résumé lisible de l'état de la session ETW ou du motif de repli.
    /// </summary>
    string StatusSummary { get; }

    /// <summary>
    /// Démarre la session ETW temps réel si la plateforme et les privilèges le permettent,
    /// ou retourne honnêtement l'état de repli (<see cref="FeatureAvailabilityStatus.RequiresElevation"/> /
    /// <see cref="FeatureAvailabilityStatus.Unavailable"/>).
    /// </summary>
    /// <returns>Statut vérifiable de capacité ETW issu de l'initialisation.</returns>
    EtwCapabilityStatus Start();

    /// <summary>
    /// Arrête proprement la session ETW temps réel et libère les ressources natives associées.
    /// </summary>
    void Stop();
}
