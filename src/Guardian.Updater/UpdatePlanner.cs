using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>
/// Composant actuellement installé.
/// </summary>
/// <param name="Kind">Famille du composant.</param>
/// <param name="Name">Nom canonique du composant.</param>
/// <param name="Version">Version installée, ou <see langword="null"/> si le composant est absent.</param>
public sealed record InstalledComponent(UpdateComponentKind Kind, string Name, string? Version);

/// <summary>
/// Décision prise pour un composant d'un manifeste.
/// </summary>
public enum UpdatePlanDecision
{
    /// <summary>La version du manifeste est plus récente : le composant peut être installé.</summary>
    Install = 0,

    /// <summary>La version installée est déjà celle du manifeste.</summary>
    UpToDate = 1,

    /// <summary>Le composant est refusé ; voir le motif.</summary>
    Rejected = 2
}

/// <summary>
/// Décision pour un composant.
/// </summary>
/// <param name="Component">Composant du manifeste.</param>
/// <param name="Decision">Décision prise.</param>
/// <param name="RejectionReason">Motif si la décision est un rejet.</param>
/// <param name="InstalledVersion">Version installée au moment de la décision.</param>
public sealed record UpdatePlanItem(
    UpdateManifestComponent Component,
    UpdatePlanDecision Decision,
    UpdateRejectionReason RejectionReason,
    string? InstalledVersion);

/// <summary>
/// Compare un manifeste vérifié aux versions installées et applique la règle anti-downgrade.
/// </summary>
public static class UpdatePlanner
{
    /// <summary>
    /// Décide, composant par composant, s'il faut installer, ignorer ou refuser.
    /// </summary>
    /// <param name="manifest">Manifeste vérifié.</param>
    /// <param name="installed">Composants actuellement installés.</param>
    /// <returns>Une décision par composant du manifeste, dans l'ordre du manifeste.</returns>
    public static IReadOnlyList<UpdatePlanItem> Plan(UpdateManifest manifest, IReadOnlyCollection<InstalledComponent> installed)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(installed);

        var items = new List<UpdatePlanItem>(manifest.Components.Count);

        foreach (var component in manifest.Components)
        {
            var current = installed.FirstOrDefault(i =>
                i.Kind == component.Kind && string.Equals(i.Name, component.Name, StringComparison.Ordinal));

            items.Add(Decide(component, current));
        }

        return items;
    }

    private static UpdatePlanItem Decide(UpdateManifestComponent component, InstalledComponent? current)
    {
        if (!ComponentVersion.TryParse(component.Version, out var offered))
        {
            return new UpdatePlanItem(component, UpdatePlanDecision.Rejected, UpdateRejectionReason.ManifestInvalid, current?.Version);
        }

        if (current?.Version is null)
        {
            return new UpdatePlanItem(component, UpdatePlanDecision.Install, UpdateRejectionReason.None, null);
        }

        if (!ComponentVersion.TryParse(current.Version, out var installedVersion))
        {
            return new UpdatePlanItem(component, UpdatePlanDecision.Rejected, UpdateRejectionReason.IncompatibleVersion, current.Version);
        }

        var comparison = offered.CompareTo(installedVersion);

        if (comparison > 0)
        {
            return new UpdatePlanItem(component, UpdatePlanDecision.Install, UpdateRejectionReason.None, current.Version);
        }

        return comparison == 0
            ? new UpdatePlanItem(component, UpdatePlanDecision.UpToDate, UpdateRejectionReason.None, current.Version)
            : new UpdatePlanItem(component, UpdatePlanDecision.Rejected, UpdateRejectionReason.DowngradeNotAllowed, current.Version);
    }
}
