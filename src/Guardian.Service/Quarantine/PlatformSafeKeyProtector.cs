using Guardian.Quarantine;

namespace Guardian.Service.Quarantine;

/// <summary>
/// Adaptateur multi-plateforme pour <see cref="IKeyProtector"/> déléguant à DPAPI sous Windows
/// et levant proprement <see cref="PlatformNotSupportedException"/> hors Windows uniquement lors d'un chiffrement effectif.
/// </summary>
public sealed class PlatformSafeKeyProtector : IKeyProtector
{
    private readonly DpapiKeyProtector? _windowsProtector = OperatingSystem.IsWindows()
        ? new DpapiKeyProtector()
        : null;

    /// <inheritdoc />
    public byte[] Protect(byte[] data)
    {
        if (!OperatingSystem.IsWindows() || _windowsProtector is null)
        {
            throw new PlatformNotSupportedException("DPAPI key protection for Guardian Quarantine is supported only on Windows.");
        }

        return _windowsProtector.Protect(data);
    }

    /// <inheritdoc />
    public byte[] Unprotect(byte[] protectedData)
    {
        if (!OperatingSystem.IsWindows() || _windowsProtector is null)
        {
            throw new PlatformNotSupportedException("DPAPI key unprotection for Guardian Quarantine is supported only on Windows.");
        }

        return _windowsProtector.Unprotect(protectedData);
    }
}
