using Guardian.Contracts.Signatures;

namespace Guardian.Signatures;

public enum SignatureSource
{
    BuiltIn = 0,
    File = 1
}

/// <summary>Résultat du chargement de la base de signatures.</summary>
/// <param name="Provider">Fournisseur prêt à l'emploi.</param>
/// <param name="Info">Version de la base, null si la provenance est inconnue (signatures intégrées).</param>
/// <param name="Source">Origine des signatures.</param>
/// <param name="Warning">Raison du repli sur les signatures intégrées, à journaliser. Null si tout va bien.</param>
public sealed record SignatureLoadResult(
    InMemorySignatureProvider Provider,
    SignatureDatabaseInfo? Info,
    SignatureSource Source,
    string? Warning);

/// <summary>
/// Charge la base de signatures depuis un fichier. En cas d'absence, de corruption ou de format
/// invalide, retombe sur les signatures intégrées et indique pourquoi : l'appelant doit journaliser
/// l'avertissement et signaler un état dégradé, car une base de signatures plus faible est un
/// affaiblissement de la détection.
/// </summary>
public static class SignatureProviderLoader
{
    public static SignatureLoadResult LoadOrFallback(
        string? databasePath,
        IEnumerable<SignatureMatch> builtInSignatures)
    {
        ArgumentNullException.ThrowIfNull(builtInSignatures);
        List<SignatureMatch> builtIn = builtInSignatures.ToList();

        if (string.IsNullOrWhiteSpace(databasePath))
        {
            return Fallback(
                builtIn,
                "Aucun chemin de base de signatures configuré : signatures intégrées utilisées.");
        }

        try
        {
            SignatureDatabase database = SignatureDatabaseFile.Load(databasePath);

            return new SignatureLoadResult(
                InMemorySignatureProvider.FromDatabase(database),
                database.Info,
                SignatureSource.File,
                null);
        }
        catch (FileNotFoundException)
        {
            return Fallback(
                builtIn,
                "Fichier de signatures introuvable : signatures intégrées utilisées.");
        }
        catch (SignatureFormatException ex)
        {
            return Fallback(
                builtIn,
                $"Base de signatures invalide ({ex.Message}) : signatures intégrées utilisées.");
        }
        catch (IOException ex)
        {
            return Fallback(
                builtIn,
                $"Base de signatures illisible ({ex.Message}) : signatures intégrées utilisées.");
        }
        catch (UnauthorizedAccessException)
        {
            return Fallback(
                builtIn,
                "Accès refusé à la base de signatures : signatures intégrées utilisées.");
        }
    }

    private static SignatureLoadResult Fallback(List<SignatureMatch> builtIn, string warning) =>
        new(new InMemorySignatureProvider(builtIn), null, SignatureSource.BuiltIn, warning);
}
