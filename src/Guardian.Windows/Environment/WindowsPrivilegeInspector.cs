using System.Globalization;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using Guardian.Contracts.Common;
using Microsoft.Win32;

namespace Guardian.Windows.Environment;

/// <summary>
/// Implémentation en lecture seule de l'inspection d'environnement Windows et de la résolution des chemins Guardian.
/// </summary>
public sealed class WindowsPrivilegeInspector : IWindowsPrivilegeInspector
{
    private const string CurrentVersionSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    /// <inheritdoc />
    public WindowsEnvironmentInfo GetEnvironmentInfo()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WindowsEnvironmentInfo(
                IsWindows: false,
                OsVersion: global::System.Environment.OSVersion.VersionString,
                WindowsEdition: "Non-Windows",
                BuildNumber: global::System.Environment.OSVersion.Version.Build.ToString(CultureInfo.InvariantCulture),
                Is64BitOperatingSystem: global::System.Environment.Is64BitOperatingSystem,
                CurrentPrivilege: PrivilegeLevel.Unknown,
                IsElevated: false,
                CurrentIdentityName: global::System.Environment.UserName);
        }

        return GetWindowsEnvironmentInfo();
    }

    /// <inheritdoc />
    public GuardianPaths GetStandardPaths(
        string? programDataRootOverride = null,
        string? programFilesRootOverride = null,
        string? localAppDataRootOverride = null)
    {
        var programFilesRoot = ResolveRoot(
            programFilesRootOverride,
            global::System.Environment.SpecialFolder.ProgramFiles);

        var programDataRoot = ResolveRoot(
            programDataRootOverride,
            global::System.Environment.SpecialFolder.CommonApplicationData);

        var localAppDataRoot = ResolveRoot(
            localAppDataRootOverride,
            global::System.Environment.SpecialFolder.LocalApplicationData);

        var programDataGuardian = Path.Combine(programDataRoot, "Guardian");
        var dataDirectory = Path.Combine(programDataGuardian, "data");

        return new GuardianPaths(
            BinariesDirectory: Path.Combine(programFilesRoot, "Guardian"),
            ConfigDirectory: Path.Combine(programDataGuardian, "config"),
            DataDirectory: dataDirectory,
            DatabaseFilePath: Path.Combine(dataDirectory, "guardian.db"),
            QuarantineDirectory: Path.Combine(programDataGuardian, "quarantine"),
            SignaturesDirectory: Path.Combine(programDataGuardian, "signatures"),
            ModelsDirectory: Path.Combine(programDataGuardian, "models"),
            LogsDirectory: Path.Combine(programDataGuardian, "logs"),
            BackupDirectory: Path.Combine(programDataGuardian, "backup"),
            UiPreferencesDirectory: Path.Combine(localAppDataRoot, "Guardian"));
    }

    /// <summary>
    /// Formate le libellé d'édition Windows à partir du registre en corrigeant la détection Windows 11 (build >= 22000).
    /// </summary>
    public static string FormatWindowsEdition(
        string? productName,
        string? editionId,
        string? buildNumber,
        string? displayVersion = null,
        string? installationType = null)
    {
        var trimmedProduct = productName?.Trim();
        var trimmedEditionId = editionId?.Trim();
        var trimmedDisplayVersion = displayVersion?.Trim();
        var trimmedInstallationType = installationType?.Trim();

        var isServer = (!string.IsNullOrWhiteSpace(trimmedProduct) &&
                        trimmedProduct.Contains("Server", StringComparison.OrdinalIgnoreCase)) ||
                       string.Equals(trimmedInstallationType, "Server", StringComparison.OrdinalIgnoreCase);

        var hasValidBuild = int.TryParse(buildNumber?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedBuild);
        var normalizedProduct = !string.IsNullOrWhiteSpace(trimmedProduct) &&
                                !isServer &&
                                hasValidBuild &&
                                parsedBuild >= 22000
            ? trimmedProduct.Replace("Windows 10", "Windows 11", StringComparison.OrdinalIgnoreCase)
            : trimmedProduct;

        string edition;
        if (!string.IsNullOrWhiteSpace(normalizedProduct))
        {
            edition = normalizedProduct;
            if (!string.IsNullOrWhiteSpace(trimmedEditionId) &&
                !IsRedundantEditionId(normalizedProduct, trimmedEditionId))
            {
                edition = $"{edition} ({trimmedEditionId})";
            }
        }
        else if (!string.IsNullOrWhiteSpace(trimmedEditionId))
        {
            edition = trimmedEditionId;
        }
        else
        {
            return "Unknown";
        }

        if (!string.IsNullOrWhiteSpace(trimmedDisplayVersion) &&
            !edition.Contains(trimmedDisplayVersion, StringComparison.OrdinalIgnoreCase))
        {
            edition = $"{edition} {trimmedDisplayVersion}";
        }

        return edition;
    }

    /// <summary>
    /// Formate la chaîne de version Windows NT en incluant le numéro de build et le correctif UBR réel.
    /// </summary>
    public static string FormatOsVersion(Version osVersion, string? buildNumber, int? ubr)
    {
        ArgumentNullException.ThrowIfNull(osVersion);

        var resolvedBuild = int.TryParse(buildNumber?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedBuild) && parsedBuild > 0
            ? parsedBuild
            : osVersion.Build;

        var revision = ubr is >= 0 ? ubr.Value : Math.Max(0, osVersion.Revision);
        return $"Microsoft Windows NT {osVersion.Major}.{osVersion.Minor}.{resolvedBuild}.{revision}";
    }

    private static bool IsRedundantEditionId(string productName, string editionId)
    {
        if (productName.Contains(editionId, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(editionId, "Professional", StringComparison.OrdinalIgnoreCase) &&
            productName.Contains("Pro", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(editionId, "Core", StringComparison.OrdinalIgnoreCase) &&
            productName.Contains("Home", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    [SupportedOSPlatform("windows")]
    private static WindowsEnvironmentInfo GetWindowsEnvironmentInfo()
    {
        var (edition, buildNumber, ubr) = ReadWindowsVersionMetadata();
        var (privilegeLevel, isElevated, identityName) = ReadCurrentPrivilege();

        return new WindowsEnvironmentInfo(
            IsWindows: true,
            OsVersion: FormatOsVersion(global::System.Environment.OSVersion.Version, buildNumber, ubr),
            WindowsEdition: edition,
            BuildNumber: buildNumber,
            Is64BitOperatingSystem: global::System.Environment.Is64BitOperatingSystem,
            CurrentPrivilege: privilegeLevel,
            IsElevated: isElevated,
            CurrentIdentityName: identityName);
    }

    [SupportedOSPlatform("windows")]
    private static (string Edition, string BuildNumber, int? Ubr) ReadWindowsVersionMetadata()
    {
        var fallbackBuild = global::System.Environment.OSVersion.Version.Build.ToString(CultureInfo.InvariantCulture);

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var currentVersion = baseKey.OpenSubKey(CurrentVersionSubKey, writable: false);
            if (currentVersion is null)
            {
                return ("Unknown", fallbackBuild, null);
            }

            var productName = currentVersion.GetValue("ProductName") as string;
            var editionId = currentVersion.GetValue("EditionID") as string;
            var displayVersion = currentVersion.GetValue("DisplayVersion") as string;
            var installationType = currentVersion.GetValue("InstallationType") as string;
            var build = currentVersion.GetValue("CurrentBuildNumber") as string
                ?? currentVersion.GetValue("CurrentBuild") as string
                ?? fallbackBuild;
            var ubr = currentVersion.GetValue("UBR") is int ubrValue ? ubrValue : (int?)null;

            var edition = FormatWindowsEdition(productName, editionId, build, displayVersion, installationType);
            return (edition, build, ubr);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return ("Unknown (RequiresElevation)", fallbackBuild, null);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (PrivilegeLevel Level, bool IsElevated, string IdentityName) ReadCurrentPrivilege()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var identityName = string.IsNullOrWhiteSpace(identity.Name)
                ? global::System.Environment.UserName
                : identity.Name;

            if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true)
            {
                return (PrivilegeLevel.LocalSystem, true, identityName);
            }

            if (identity.User?.IsWellKnown(WellKnownSidType.LocalServiceSid) == true)
            {
                return (PrivilegeLevel.LocalService, false, identityName);
            }

            if (identity.User?.IsWellKnown(WellKnownSidType.NetworkServiceSid) == true)
            {
                return (PrivilegeLevel.NetworkService, false, identityName);
            }

            var principal = new WindowsPrincipal(identity);
            var isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);

            return (
                isAdmin ? PrivilegeLevel.Administrator : PrivilegeLevel.StandardUser,
                isAdmin,
                identityName);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return (PrivilegeLevel.Unknown, false, global::System.Environment.UserName);
        }
    }

    private static string ResolveRoot(string? overridePath, global::System.Environment.SpecialFolder folder)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return Path.GetFullPath(overridePath);
        }

        var resolved = global::System.Environment.GetFolderPath(folder);
        return string.IsNullOrWhiteSpace(resolved)
            ? Path.GetTempPath()
            : Path.GetFullPath(resolved);
    }
}
