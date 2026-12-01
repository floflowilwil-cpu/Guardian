# Guardian.Updater — Vérification des mises à jour signées

**Module :** `Guardian.Updater`
**Responsable :** Développeur 5 (Ange)
**Relecture supplémentaire :** obligatoire (module sensible)
**État :** temps 1 (noyau de vérification hors ligne). Le téléchargement, l'installation et le retour arrière sont le temps 2.

## 1. Objectif et modèle de menace

Aucune mise à jour non authentifiée ne doit jamais être installée. Le noyau décide, **sans accès réseau ni disque**, si un manifeste est digne de confiance.

Attaques couvertes :

| Attaque | Défense | Motif de rejet |
|---|---|---|
| Manifeste ou fichier modifié en transit | Signature ECDSA sur les octets exacts ; SHA-256 de chaque fichier | `InvalidSignature`, `HashMismatch` |
| Faux serveur de mise à jour | Seules les clés de confiance intégrées valident | `InvalidSignature` |
| Clé de signature compromise | Révocation par identifiant, rotation par clés multiples | `InvalidSignature` |
| Rejeu d'un ancien manifeste (même signé) | Numéro de séquence mémorisé | `ManifestReplayed` |
| Manifeste figé éternellement | Date de fin de validité, fenêtre maximale de 90 jours | `ManifestExpired`, `ManifestInvalid` |
| Retour à une version vulnérable (downgrade) | Comparaison de version par composant | `DowngradeNotAllowed` |
| Traversée de chemin (`..\..\evil.dll`) | Noms de fichiers limités à `[A-Za-z0-9._-]`, jamais de séparateur | `ManifestInvalid` |
| Manifeste piégé (champs inconnus, énumérations numériques) | JSON strict : propriété inconnue refusée | `ManifestInvalid` |
| Déni de service par fichier géant | Bornes de taille (manifeste 256 Kio, composant 2 Gio, 64 composants) | `ManifestInvalid` |

## 2. Formats

**Manifeste** (`manifest.json`, schéma 1) : `schemaVersion`, `sequence`, `issuedAtUtc`, `expiresAtUtc`, `components[]`
avec pour chacun `kind`, `name`, `version` (numérique `a.b[.c[.d]]`), `sha256` (hex, 64), `sizeBytes`, `fileName`.

**Signature** (`manifest.sig.json`, détachée) : `keyId`, `algorithm` (`ES256` uniquement), `signature` (Base64 de 64 octets,
ECDSA P-256 / SHA-256, format IEEE P1363).

La signature porte sur les **octets exacts** du fichier manifeste : aucune canonicalisation, donc aucune ambiguïté d'interprétation.

## 3. Ordre de vérification (`UpdateManifestVerifier`)

1. Bornes de taille du manifeste et de l'enveloppe.
2. Enveloppe lisible, algorithme `ES256`, Base64 valide, longueur 64 octets.
3. Clé connue et non révoquée.
4. Signature valide sur les octets du manifeste.
5. **Seulement alors**, lecture du JSON (un contenu non authentifié n'est jamais interprété).
6. Validation de structure : schéma, séquence ≥ 1, fenêtre de validité, composants (noms, version, empreinte, taille, doublons).
7. Date : pas dans le futur (tolérance de 5 minutes), pas expiré.
8. Séquence non inférieure à la dernière acceptée.

Ensuite :
- `UpdatePlanner` applique l'anti-downgrade composant par composant : `Install`, `UpToDate` ou `Rejected`.
- `UpdateComponentFileVerifier` contrôle la taille puis le SHA-256 du fichier téléchargé (comparaison à temps constant).

## 4. Gestion des clés

- Algorithme : ECDSA P-256 via les API .NET (CNG). Les clés de confiance sont des clés **publiques** (SubjectPublicKeyInfo).
- **Aucune clé privée dans Git, ni dans l'application.** La clé de signature des publications vit dans les secrets de la CI (GitHub Actions) ou un coffre dédié.
- Rotation : publier la nouvelle clé publique dans une version de Guardian, signer avec l'ancienne puis la nouvelle pendant la transition, révoquer l'ancienne (`IsRevoked`).
- Un jeu de clés vide, en double, non P-256 ou invalide est refusé au démarrage du vérificateur.

### Outil de signature

`tools/Guardian.UpdateSigner` signe les octets exacts d'un manifeste déjà écrit et produit `manifest.sig.json` au format attendu.
Il refuse les clés qui ne sont pas ECDSA P-256, les manifestes mal formés ou invalides selon `UpdateManifestVerifier`,
et n'écrase jamais un fichier de signature existant. La clé privée est lue depuis
`GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM` : elle ne doit apparaître ni dans les arguments de processus, ni dans Git, ni dans les journaux.

Exemple local de développement PowerShell :

```powershell
$env:GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM = Get-Content `
  (Join-Path $env:USERPROFILE 'GuardianSigning\UpdateKey\guardian-update-private.pem') -Raw
dotnet run --project tools/Guardian.UpdateSigner -- `
  guardian-update-dev-2026-12 `
  C:\GuardianData\Guardian\release\manifest.json `
  C:\GuardianData\Guardian\release\manifest.sig.json
Remove-Item Env:GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM
```

La clé intégrée `guardian-update-dev-2026-12` est réservée au développement. Avant toute publication, l'équipe doit la remplacer
par une clé de publication qu'elle contrôle et conserver sa partie privée dans un secret de CI ou un coffre dédié.

## 5. Reste à faire (temps 2)

- Décision de l'équipe sur l'hébergement et configuration de `Updates:ManifestUri` vers une URL HTTPS se terminant par `manifest.json`.
- L'interface peut vérifier le manifeste signé et demander le téléchargement d'un composant publié. Le service télécharge en tâche asynchrone, vérifie taille et SHA-256, puis le place en staging; il ne l'installe pas.
- Le dernier numéro de séquence accepté est conservé sous `%ProgramData%\Guardian\updates\sequence-state.json` pour rejeter les manifestes plus anciens.
- Commandes IPC en place : `CheckForUpdates`, `DownloadUpdate`, `GetUpdateDownloadJob`. Le téléchargement et l'installation atomiques, l'installateur privilégié, la conservation de l'ancienne version, le rollback et l'historique restent à implémenter.
- `Guardian.UpdateSigner` est intégré pour signer les octets exacts; il vérifie que la clé privée correspond à une clé publique de confiance embarquée.
- Mises à jour de l'application elle-même : vérifiées puis confiées à l'installateur, jamais remplacées par le service en cours d'exécution.

La configuration réseau est absente par défaut, donc l'écran Mises à jour indique la capacité indisponible jusqu'à ce que l'équipe publie le manifeste et configure `Updates:ManifestUri`. Ne pas déployer la clé de développement comme clé de publication.
