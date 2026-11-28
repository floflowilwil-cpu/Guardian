using Guardian.Contracts.Common;
using Guardian.Quarantine;
using Guardian.Service.Configuration;
using Guardian.Windows.Environment;
using Guardian.Windows.Security;
using Microsoft.Extensions.Logging;

namespace Guardian.Service.Quarantine;

/// <summary>
/// Résout et durcit les permissions NTFS du répertoire de quarantaine Guardian.
/// </summary>
public static class QuarantineDirectoryResolver
{
    /// <summary>
    /// Détermine le chemin du dossier de quarantaine selon les options du service et la plateforme.
    /// </summary>
    /// <param name="privilegeInspector">Inspecteur de chemins standards Windows.</param>
    /// <param name="options">Options validées du service.</param>
    /// <returns>Chemin absolu du répertoire de quarantaine.</returns>
    public static string ResolvePath(
        IWindowsPrivilegeInspector privilegeInspector,
        GuardianServiceOptions options)
    {
        ArgumentNullException.ThrowIfNull(privilegeInspector);
        ArgumentNullException.ThrowIfNull(options);

        if (!string.IsNullOrWhiteSpace(options.QuarantineDirectoryOverride))
        {
            return Path.GetFullPath(options.QuarantineDirectoryOverride);
        }

        if (!string.IsNullOrWhiteSpace(options.DataDirectoryOverride))
        {
            return Path.Combine(Path.GetFullPath(options.DataDirectoryOverride), "quarantine");
        }

        return OperatingSystem.IsWindows()
            ? Path.GetFullPath(FileQuarantineService.DefaultRoot)
            : Path.Combine(privilegeInspector.GetStandardPaths().DataDirectory, "quarantine");
    }

    /// <summary>
    /// Crée au besoin le dossier de quarantaine (ainsi que son parent immédiat s'il n'existe pas encore)
    /// avec des ACL NTFS restrictives sous Windows avant l'initialisation de <see cref="FileQuarantineService"/>.
    /// </summary>
    /// <param name="quarantineDirectory">Chemin cible du dossier de quarantaine.</param>
    /// <param name="aclInspector">Inspecteur/durcisseur d'ACL NTFS.</param>
    /// <param name="logger">Journaliseur optionnel.</param>
    /// <returns>Indique si le dossier respecte les ACL restrictives et liste les motifs éventuels.</returns>
    public static (bool IsRestrictive, IReadOnlyList<string> Reasons) EnsureHardenedDirectory(
        string quarantineDirectory,
        IWindowsAclInspector aclInspector,
        ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(quarantineDirectory);
        ArgumentNullException.ThrowIfNull(aclInspector);

        var fullPath = Path.GetFullPath(quarantineDirectory);

        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(fullPath);
            return (false, ["Quarantine ACL enforcement is running in non-Windows degraded mode."]);
        }

        var parent = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(parent) && !Directory.Exists(parent))
        {
            TryCreateWithRestrictiveAcl(parent, aclInspector, logger);
        }

        if (!Directory.Exists(fullPath))
        {
            TryCreateWithRestrictiveAcl(fullPath, aclInspector, logger);
        }

        if (!Directory.Exists(fullPath))
        {
            return (false, ["Quarantine directory could not be created with current permissions."]);
        }

        var audit = aclInspector.AuditPathAcl(fullPath);
        if (audit.Availability == FeatureAvailabilityStatus.Available && !audit.IsRestrictive)
        {
            try
            {
                aclInspector.ApplyRestrictiveDirectoryAcl(fullPath, includeCurrentUser: true);
                audit = aclInspector.AuditPathAcl(fullPath);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                logger?.LogWarning(ex, "Unable to harden existing quarantine directory ACL at '{Directory}'.", fullPath);
                return (false, ["Quarantine directory ACL could not be restricted under current privileges."]);
            }
        }

        return audit.Availability == FeatureAvailabilityStatus.Available
            ? (audit.IsRestrictive, audit.Findings)
            : (false, audit.Findings.Count > 0 ? audit.Findings : ["Quarantine ACL audit did not report Available."]);
    }

    private static void TryCreateWithRestrictiveAcl(
        string directory,
        IWindowsAclInspector aclInspector,
        ILogger? logger)
    {
        try
        {
            aclInspector.ApplyRestrictiveDirectoryAcl(directory, includeCurrentUser: true);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            logger?.LogWarning(ex, "Could not create/harden directory ACL for '{Directory}'; falling back to default creation if permitted.", directory);
            try
            {
                Directory.CreateDirectory(directory);
            }
            catch (Exception createEx) when (createEx is UnauthorizedAccessException or IOException)
            {
                logger?.LogError(createEx, "Directory creation failed for '{Directory}'.", directory);
            }
        }
    }
}
