using System.Text.RegularExpressions;

namespace Guardian.Updater;

/// <summary>
/// Lecture stricte des versions de composants : <c>majeur.mineur[.build[.révision]]</c>, chiffres uniquement.
/// </summary>
internal static partial class ComponentVersion
{
    [GeneratedRegex(@"^\d{1,9}(\.\d{1,9}){1,3}$", RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();

    public static bool TryParse(string? text, out Version version)
    {
        version = new Version(0, 0);

        if (string.IsNullOrEmpty(text) || text.Length > 32 || !VersionPattern().IsMatch(text))
        {
            return false;
        }

        return Version.TryParse(text, out version!);
    }
}
