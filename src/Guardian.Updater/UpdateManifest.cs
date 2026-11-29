using Guardian.Contracts.Updates;

namespace Guardian.Updater;

/// <summary>
/// Composant décrit par un manifeste de mise à jour.
/// </summary>
/// <param name="Kind">Famille du composant.</param>
/// <param name="Name">Nom canonique du composant (lettres, chiffres, point, tiret et tiret bas).</param>
/// <param name="Version">Version au format numérique <c>majeur.mineur[.build[.révision]]</c>.</param>
/// <param name="Sha256">Empreinte SHA-256 du fichier, en hexadécimal (64 caractères).</param>
/// <param name="SizeBytes">Taille exacte du fichier en octets.</param>
/// <param name="FileName">Nom du fichier, sans aucun séparateur de chemin.</param>
public sealed record UpdateManifestComponent(
    UpdateComponentKind Kind,
    string Name,
    string Version,
    string Sha256,
    long SizeBytes,
    string FileName);

/// <summary>
/// Manifeste de mise à jour. N'a de valeur qu'après vérification de sa signature.
/// </summary>
/// <param name="SchemaVersion">Version du format du manifeste (actuellement 1).</param>
/// <param name="Sequence">Numéro de séquence strictement croissant d'une publication à l'autre (anti-rejeu).</param>
/// <param name="IssuedAtUtc">Date UTC de publication.</param>
/// <param name="ExpiresAtUtc">Date UTC de fin de validité.</param>
/// <param name="Components">Composants publiés.</param>
public sealed record UpdateManifest(
    int SchemaVersion,
    long Sequence,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    IReadOnlyList<UpdateManifestComponent> Components);

/// <summary>
/// Enveloppe de signature détachée, stockée à côté du manifeste.
/// </summary>
/// <param name="KeyId">Identifiant de la clé de signature.</param>
/// <param name="Algorithm">Algorithme de signature ; seule la valeur <c>ES256</c> est acceptée.</param>
/// <param name="Signature">Signature ECDSA P-256 / SHA-256 au format IEEE P1363 (64 octets), encodée en Base64.</param>
public sealed record UpdateSignatureEnvelope(
    string KeyId,
    string Algorithm,
    string Signature);

/// <summary>
/// État mémorisé servant à rejeter les manifestes rejoués.
/// </summary>
/// <param name="LastAcceptedSequence">Plus grand numéro de séquence déjà accepté (0 si aucun).</param>
public sealed record UpdatePolicyState(long LastAcceptedSequence)
{
    /// <summary>État initial : aucun manifeste encore accepté.</summary>
    public static UpdatePolicyState Initial { get; } = new(0);
}
