using System.IO;
using System.Text.Json;

namespace Guardian.Desktop.Infrastructure;

public enum ExclusionAddResult
{
    Added,
    Duplicate,
    Invalid,
    TooBroad,
}

/// <summary>Dossier exclu des analyses par l'utilisateur.</summary>
public sealed record ExclusionEntry(string Path, DateTime AddedAt);

/// <summary>
/// Exclusions d'analyse choisies par l'utilisateur, conservées dans %LocalAppData%\Guardian\exclusions.json.
/// Une exclusion est un dossier : ni la racine d'un lecteur ni le dossier Windows ne peuvent être exclus.
/// Mesure transitoire côté interface : en production, les exclusions seront appliquées et auditées par le
/// moteur de scan (Guardian.Scanner) et la politique, pas seulement filtrées à l'affichage.
/// </summary>
public sealed class ExclusionStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly object _gate = new();
    private readonly string _file;
    private readonly List<ExclusionEntry> _entries;

    public ExclusionStore(string file)
    {
        _file = file;
        _entries = Load();
    }

    public static string DefaultPath => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Guardian", "exclusions.json");

    public static ExclusionStore Default { get; } = new(DefaultPath);

    /// <summary>Levé après chaque ajout ou suppression.</summary>
    public event Action? Changed;

    public IReadOnlyList<ExclusionEntry> Entries
    {
        get
        {
            lock (_gate)
            {
                return _entries.ToArray();
            }
        }
    }

    public ExclusionAddResult Add(string? path)
    {
        if (!TryNormalize(path, out var full))
        {
            return ExclusionAddResult.Invalid;
        }

        if (IsTooBroad(full))
        {
            return ExclusionAddResult.TooBroad;
        }

        lock (_gate)
        {
            if (_entries.Any(e => Same(e.Path, full)))
            {
                return ExclusionAddResult.Duplicate;
            }

            _entries.Insert(0, new ExclusionEntry(full, DateTime.Now));
            Save();
        }

        Changed?.Invoke();
        return ExclusionAddResult.Added;
    }

    public bool Remove(string path)
    {
        if (!TryNormalize(path, out var full))
        {
            return false;
        }

        bool removed;
        lock (_gate)
        {
            removed = _entries.RemoveAll(e => Same(e.Path, full)) > 0;
            if (removed)
            {
                Save();
            }
        }

        if (removed)
        {
            Changed?.Invoke();
        }

        return removed;
    }

    /// <summary>Vrai si le fichier se trouve dans un dossier exclu (la comparaison respecte les limites de dossier).</summary>
    public bool IsExcluded(string? filePath)
    {
        if (!TryNormalize(filePath, out var full))
        {
            return false;
        }

        lock (_gate)
        {
            foreach (var entry in _entries)
            {
                if (Same(entry.Path, full)
                    || full.StartsWith(entry.Path + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static bool TryNormalize(string? path, out string full)
    {
        full = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            var trimmed = path.Trim();
            if (!System.IO.Path.IsPathRooted(trimmed))
            {
                return false;
            }

            full = System.IO.Path.GetFullPath(trimmed)
                .TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
            if (full.Length == 0)
            {
                full = System.IO.Path.DirectorySeparatorChar.ToString();
            }

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool IsTooBroad(string full)
    {
        var root = System.IO.Path.GetPathRoot(full)?.TrimEnd(
            System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar) ?? string.Empty;
        if (root.Length == 0 ? full.Length <= 1 : Same(full, root))
        {
            return true;
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windows))
        {
            windows = windows.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
            if (Same(full, windows)
                || full.StartsWith(windows + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private List<ExclusionEntry> Load()
    {
        try
        {
            if (File.Exists(_file))
            {
                return JsonSerializer.Deserialize<List<ExclusionEntry>>(File.ReadAllText(_file)) ?? new();
            }
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Lecture des exclusions");
        }

        return new();
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(_file)!);
            File.WriteAllText(_file, JsonSerializer.Serialize(_entries, JsonOptions));
        }
        catch (Exception ex)
        {
            AppLog.Write(ex, "Écriture des exclusions");
        }
    }
}
