namespace Guardian.Policy;

/// <summary>
/// Garde-fou centralisé empêchant toute remédiation, quarantaine ou restauration vers les répertoires
/// critiques du système d'exploitation, de Microsoft Defender ou de Guardian lui-même.
/// </summary>
public static class ProtectedPathGuard
{
    /// <summary>
    /// Détermine si <paramref name="candidatePath"/> pointe vers une racine disque ou un répertoire protégé.
    /// </summary>
    /// <param name="candidatePath">Chemin cible à vérifier.</param>
    /// <param name="additionalProtectedDirectories">Dossiers protégés additionnels (ex. magasin de quarantaine).</param>
    /// <returns><see langword="true"/> si le chemin est protégé et interdit à l'action demandée.</returns>
    public static bool IsProtectedSystemOrGuardianPath(
        string? candidatePath,
        IEnumerable<string>? additionalProtectedDirectories = null)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(candidatePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return true;
        }

        var root = Path.GetPathRoot(fullPath);
        if (!string.IsNullOrWhiteSpace(root) &&
            string.Equals(
                Path.TrimEndingDirectorySeparator(fullPath),
                Path.TrimEndingDirectorySeparator(root),
                StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IsPathWithinOrEqual(fullPath, AppContext.BaseDirectory))
        {
            return true;
        }

        if (additionalProtectedDirectories is not null)
        {
            foreach (var dir in additionalProtectedDirectories)
            {
                if (IsPathWithinOrEqual(fullPath, dir))
                {
                    return true;
                }
            }
        }

        if (OperatingSystem.IsWindows())
        {
            var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

            if (IsPathWithinOrEqual(fullPath, windowsDir) ||
                IsPathWithinOrEqual(fullPath, systemDir) ||
                (!string.IsNullOrWhiteSpace(programFiles) && IsPathWithinOrEqual(fullPath, Path.Combine(programFiles, "Windows Defender"))) ||
                (!string.IsNullOrWhiteSpace(programData) && IsPathWithinOrEqual(fullPath, Path.Combine(programData, "Microsoft", "Windows Defender"))))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPathWithinOrEqual(string candidateFullPath, string? protectedDir)
    {
        if (string.IsNullOrWhiteSpace(protectedDir))
        {
            return false;
        }

        string normalizedProtected;
        try
        {
            normalizedProtected = Path.TrimEndingDirectorySeparator(Path.GetFullPath(protectedDir));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var normalizedCandidate = Path.TrimEndingDirectorySeparator(candidateFullPath);
        if (string.Equals(normalizedCandidate, normalizedProtected, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return normalizedCandidate.StartsWith(normalizedProtected + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            || normalizedCandidate.StartsWith(normalizedProtected + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }
}
