using Guardian.Contracts.Scanning;

namespace Guardian.Scanner;

/// <summary>
/// Applique les exclusions d'analyse. Une exclusion est un dossier : ni la racine d'un lecteur,
/// ni le dossier Windows (ni ses sous-dossiers) ne peuvent être exclus. Les exclusions invalides ou
/// trop larges sont rejetées et signalées, jamais appliquées.
/// </summary>
public sealed class ScanExclusionMatcher
{
    private readonly string[] _folders;
    private readonly string[] _prefixes;

    private ScanExclusionMatcher(string[] folders, string[] rejected)
    {
        _folders = folders;
        _prefixes = folders.Select(f => f + Path.DirectorySeparatorChar).ToArray();
        ActivePaths = folders;
        RejectedPaths = rejected;
    }

    public static ScanExclusionMatcher Empty { get; } = new([], []);

    /// <summary>Exclusions appliquées (chemins normalisés, sans doublon).</summary>
    public IReadOnlyList<string> ActivePaths { get; }

    /// <summary>Exclusions refusées (chemins tels que fournis).</summary>
    public IReadOnlyList<string> RejectedPaths { get; }

    public static ScanExclusionMatcher Create(IEnumerable<ScanExclusion> exclusions)
    {
        ArgumentNullException.ThrowIfNull(exclusions);

        var active = new List<string>();
        var rejected = new List<string>();

        foreach (ScanExclusion exclusion in exclusions)
        {
            string? normalized = Normalize(exclusion.FolderPath);

            if (normalized is null || IsTooBroad(normalized))
            {
                rejected.Add(exclusion.FolderPath ?? string.Empty);
                continue;
            }

            if (!active.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                active.Add(normalized);
            }
        }

        return new ScanExclusionMatcher(active.ToArray(), rejected.ToArray());
    }

    /// <summary>Vrai si le fichier se trouve dans un dossier exclu (la comparaison ignore la casse).</summary>
    public bool IsExcluded(string filePath)
    {
        if (_folders.Length == 0 || string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        for (int i = 0; i < _folders.Length; i++)
        {
            if (string.Equals(filePath, _folders[i], StringComparison.OrdinalIgnoreCase)
                || filePath.StartsWith(_prefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? Normalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string trimmed = path.Trim();

        if (!Path.IsPathRooted(trimmed))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(trimmed)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            return null;
        }
    }

    private static bool IsTooBroad(string normalized)
    {
        string root = (Path.GetPathRoot(normalized) ?? string.Empty)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        // Racine d'un lecteur ou d'un partage réseau, ou chemin sans racine.
        if (root.Length == 0 || string.Equals(normalized, root, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        return windows.Length > 0
            && (string.Equals(normalized, windows, StringComparison.OrdinalIgnoreCase)
                || normalized.StartsWith(windows + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
    }
}
