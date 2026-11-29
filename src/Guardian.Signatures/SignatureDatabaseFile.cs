using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Guardian.Contracts.AI.Models;
using Guardian.Contracts.Signatures;

namespace Guardian.Signatures;

/// <summary>Base de signatures chargée depuis un fichier.</summary>
public sealed record SignatureDatabase(
    IReadOnlyList<SignatureMatch> Signatures,
    SignatureDatabaseInfo Info);

internal sealed class SignatureFileDto
{
    public int FormatVersion { get; set; }

    public string? DatabaseVersion { get; set; }

    public DateTime GeneratedAtUtc { get; set; }

    public string? IntegritySha256 { get; set; }

    public List<SignatureEntryDto>? Signatures { get; set; }
}

internal sealed class SignatureEntryDto
{
    public string? Id { get; set; }

    public string? Sha256 { get; set; }

    public string? Name { get; set; }

    public string? Family { get; set; }

    public string? Severity { get; set; }
}

/// <summary>
/// Lecture, écriture et validation du fichier de signatures (JSON versionné).
/// Le contrôle d'intégrité détecte la corruption et les modifications simples ;
/// il ne prouve pas l'origine du fichier (c'est le rôle de la signature des mises à jour).
/// </summary>
public static class SignatureDatabaseFile
{
    public const int CurrentFormatVersion = 1;

    /// <summary>Taille maximale acceptée pour un fichier de signatures (50 Mo).</summary>
    public const long MaxFileBytes = 50L * 1024 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    public static SignatureDatabase Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("Fichier de signatures introuvable.", path);
        }

        if (info.Length > MaxFileBytes)
        {
            throw new SignatureFormatException("Fichier de signatures trop volumineux.");
        }

        SignatureFileDto? dto;

        try
        {
            string json = File.ReadAllText(path, Encoding.UTF8);
            dto = JsonSerializer.Deserialize<SignatureFileDto>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new SignatureFormatException("Fichier de signatures illisible (JSON invalide).", ex);
        }

        if (dto is null)
        {
            throw new SignatureFormatException("Fichier de signatures vide.");
        }

        if (dto.FormatVersion != CurrentFormatVersion)
        {
            throw new SignatureFormatException(
                $"Version de format non supportée : {dto.FormatVersion}.");
        }

        if (string.IsNullOrWhiteSpace(dto.DatabaseVersion)
            || dto.Signatures is null
            || string.IsNullOrWhiteSpace(dto.IntegritySha256))
        {
            throw new SignatureFormatException(
                "Fichier de signatures incomplet : version, liste ou contrôle d'intégrité manquant.");
        }

        var signatures = new List<SignatureMatch>(dto.Signatures.Count);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (SignatureEntryDto entry in dto.Signatures)
        {
            SignatureMatch signature = ToSignature(entry);

            if (!seenIds.Add(signature.SignatureId))
            {
                throw new SignatureFormatException($"Doublon d'identifiant : {signature.SignatureId}.");
            }

            if (!seenHashes.Add(signature.Sha256))
            {
                throw new SignatureFormatException($"Doublon d'empreinte SHA-256 : {signature.Sha256}.");
            }

            signatures.Add(signature);
        }

        string expected = ComputeIntegrity(dto.FormatVersion, dto.DatabaseVersion, signatures);

        if (!string.Equals(expected, dto.IntegritySha256.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            throw new SignatureFormatException(
                "Contrôle d'intégrité échoué : le fichier a été modifié ou est corrompu.");
        }

        var databaseInfo = new SignatureDatabaseInfo(
            dto.DatabaseVersion,
            dto.GeneratedAtUtc,
            signatures.Count);

        return new SignatureDatabase(signatures, databaseInfo);
    }

    public static void Save(
        string path,
        string databaseVersion,
        DateTime generatedAtUtc,
        IEnumerable<SignatureMatch> signatures)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(signatures);
        RequireSafeText(databaseVersion, "version de la base");

        var normalized = new List<SignatureMatch>();
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (SignatureMatch signature in signatures)
        {
            Validate(signature);
            SignatureMatch item = signature with { Sha256 = signature.Sha256.ToLowerInvariant() };

            if (!seenIds.Add(item.SignatureId))
            {
                throw new SignatureFormatException($"Doublon d'identifiant : {item.SignatureId}.");
            }

            if (!seenHashes.Add(item.Sha256))
            {
                throw new SignatureFormatException($"Doublon d'empreinte SHA-256 : {item.Sha256}.");
            }

            normalized.Add(item);
        }

        var dto = new SignatureFileDto
        {
            FormatVersion = CurrentFormatVersion,
            DatabaseVersion = databaseVersion,
            GeneratedAtUtc = DateTime.SpecifyKind(generatedAtUtc, DateTimeKind.Utc),
            IntegritySha256 = ComputeIntegrity(CurrentFormatVersion, databaseVersion, normalized),
            Signatures = normalized
                .Select(s => new SignatureEntryDto
                {
                    Id = s.SignatureId,
                    Sha256 = s.Sha256,
                    Name = s.ThreatName,
                    Family = s.ThreatFamily,
                    Severity = s.Severity.ToString()
                })
                .ToList()
        };

        string json = JsonSerializer.Serialize(dto, JsonOptions);
        string temporaryPath = path + ".tmp";

        File.WriteAllText(temporaryPath, json, new UTF8Encoding(false));
        File.Move(temporaryPath, path, overwrite: true);
    }

    /// <summary>Calcule l'empreinte d'intégrité d'un contenu de base de signatures.</summary>
    public static string ComputeIntegrity(
        int formatVersion,
        string databaseVersion,
        IEnumerable<SignatureMatch> signatures)
    {
        var builder = new StringBuilder();
        builder.Append("guardian-signatures|").Append(formatVersion).Append('|').Append(databaseVersion).Append('\n');

        foreach (SignatureMatch signature in signatures.OrderBy(s => s.SignatureId, StringComparer.Ordinal))
        {
            builder
                .Append(signature.SignatureId).Append('|')
                .Append(signature.Sha256.ToLowerInvariant()).Append('|')
                .Append(signature.ThreatName).Append('|')
                .Append(signature.ThreatFamily ?? string.Empty).Append('|')
                .Append(signature.Severity).Append('\n');
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString()));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static SignatureMatch ToSignature(SignatureEntryDto entry)
    {
        bool severityParsed = Enum.TryParse(entry.Severity, ignoreCase: true, out SignalSeverity severity);

        if (!severityParsed || !Enum.IsDefined(severity))
        {
            throw new SignatureFormatException(
                $"Gravité invalide pour la signature '{entry.Id}'.");
        }

        var signature = new SignatureMatch
        {
            SignatureId = entry.Id ?? string.Empty,
            Sha256 = (entry.Sha256 ?? string.Empty).Trim().ToLowerInvariant(),
            ThreatName = entry.Name ?? string.Empty,
            ThreatFamily = string.IsNullOrWhiteSpace(entry.Family) ? null : entry.Family,
            Severity = severity
        };

        Validate(signature);
        return signature;
    }

    private static void Validate(SignatureMatch signature)
    {
        if (!Sha256Format.IsValid(signature.Sha256))
        {
            throw new SignatureFormatException(
                $"SHA-256 invalide pour la signature '{signature.SignatureId}'.");
        }

        RequireSafeText(signature.SignatureId, "identifiant");
        RequireSafeText(signature.ThreatName, "nom de la menace");

        if (signature.ThreatFamily is not null)
        {
            RequireSafeText(signature.ThreatFamily, "famille");
        }
    }

    private static void RequireSafeText(string? value, string field)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Any(c => c == '|' || char.IsControl(c)))
        {
            throw new SignatureFormatException(
                $"Champ « {field} » invalide : vide ou contenant un caractère interdit.");
        }
    }
}
