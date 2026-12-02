
# Guardian.Updater — Vérification des mises à jour signées

**Module :** `Guardian.Updater`
**Responsable :** Développeur 5 (Ange)
**Relecture supplémentaire :** obligatoire (module sensible)
**État :** temps 1 (noyau de vérification hors ligne), temps 2a (stockage versionné, installation atomique, retour arrière) et source GitHub Releases. Restent à finaliser : le service `IUpdateService`, la mémorisation persistante de la séquence, l'historique et l'intégration complète de l'IPC et de la publication.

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

**Manifeste** (`manifest.json`, schéma 1) : `schemaVersion`, `sequence`, `issuedAtUtc`, `expiresAtUtc`, `components[]`, avec pour chacun `kind`, `name`, `version` (numérique `a.b[.c[.d]]`), `sha256` (hex, 64), `sizeBytes`, `fileName`.

**Signature** (`manifest.sig.json`, détachée) : `keyId`, `algorithm` (`ES256` uniquement), `signature` (Base64 de 64 octets, ECDSA P-256 / SHA-256, format IEEE P1363).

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

Il refuse les clés qui ne sont pas ECDSA P-256, les manifestes mal formés ou invalides selon `UpdateManifestVerifier`, et n'écrase jamais un fichier de signature existant.

La clé privée est lue depuis `GUARDIAN_UPDATE_SIGNING_PRIVATE_KEY_PEM` : elle ne doit apparaître ni dans les arguments de processus, ni dans Git, ni dans les journaux.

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

La clé intégrée `guardian-update-dev-2026-12` est réservée au développement. Avant toute publication, l'équipe doit la remplacer par une clé de publication qu'elle contrôle et conserver sa partie privée dans un secret de CI ou un coffre dédié.

L'outil vérifie également que la clé privée utilisée correspond à une clé publique de confiance embarquée.

## 5. Installation et retour arrière (temps 2a)

**Magasin (`ComponentStore`) :** `{racine}/{Famille}/{Nom}/versions/{version}/{fichier}` et un pointeur `current.json`.

Le pointeur est remplacé par écriture d'un fichier temporaire puis substitution : il est toujours entier, même en cas de coupure. Seules la version active et la précédente sont conservées.

**Installation (`UpdateInstaller`)**, pour un composant d'un manifeste déjà authentifié :

1. Anti-downgrade (version plus ancienne refusée ; version identique = déjà à jour).
2. Téléchargement borné par la taille déclarée dans un dossier de transit.
3. Dépôt dans le dossier de version, puis **vérification taille + SHA-256 sur l'emplacement définitif** (pas de fenêtre entre contrôle et utilisation).
4. Bascule atomique du pointeur actif, puis purge des anciennes versions.

En cas d'échec à n'importe quelle étape, la version active reste inchangée et les fichiers partiels sont supprimés.

Une activation directe vers une version plus ancienne est aussi refusée par le magasin ; seul le **retour arrière** (un cran) y est autorisé.

Les mises à jour du composant `Application` ne sont pas appliquées par le service : elles sont confiées à l'installateur (le service ne remplace pas ses propres binaires).

**Source (`IUpdateSource`) :** le contenu fourni n'est jamais fiable avant vérification. `FileSystemUpdateSource` lit un dossier local (publication hors ligne, tests) et refuse tout nom de fichier qui sortirait du dossier.

## 6. Hébergement : GitHub Releases

Chaque publication est une release GitHub contenant : `manifest.json`, `manifest.sig.json` et les fichiers des composants.

`HttpUpdateSource` lit `https://github.com/{propriétaire}/{dépôt}/releases/latest/download/{fichier}` (ou `.../releases/download/{tag}/{fichier}`), sans passer par l'API GitHub.

**GitHub est un simple transport, non fiable.** Même un compte GitHub compromis ne peut pas faire installer un fichier : il faudrait aussi la clé privée de signature.

Garde-fous :

- HTTPS uniquement, port par défaut, aucun identifiant dans l'adresse.
- Serveurs autorisés (revérifiés à **chaque** redirection) : `github.com`, `release-assets.githubusercontent.com` et les anciens noms `objects.githubusercontent.com`, `github-releases.githubusercontent.com`.
- Redirections suivies à la main, au plus 5 ; client HTTP sans cookies ni décompression automatique (`CreateHttpClient`).
- Taille annoncée comparée à la taille déclarée dans le manifeste ; le téléchargement est de toute façon borné par l'installateur.
- Les adresses de redirection portent des identifiants temporaires : jamais journalisées (seul le chemin l'est).
- **Aucun jeton dans l'application** : le dépôt de publication doit donc être **public** (ou un dépôt de publication dédié, distinct du code source).

Limites connues :

- Si une nouvelle release paraît entre le manifeste et un composant, l'empreinte ne correspond plus : échec propre, nouvelle tentative possible.
- Une indisponibilité de GitHub est un échec technique (`Failed`), jamais un rejet de sécurité ; le service réessaiera plus tard.

## 7. Intégration du service, configuration et IPC

La configuration réseau est absente par défaut. L'équipe doit définir `Updates:ManifestUri` vers une URL HTTPS se terminant par `manifest.json`.

L'interface peut vérifier le manifeste signé et demander le téléchargement d'un composant publié. Le service télécharge en tâche asynchrone, vérifie la taille et le SHA-256, puis place le composant en staging. Le téléchargement ne signifie pas que le composant est automatiquement installé.

Les commandes IPC suivantes sont présentes dans la version intégrée sur `main` :

- `CheckForUpdates` : demander la vérification des mises à jour.
- `DownloadUpdate` : demander le téléchargement d'un composant.
- `GetUpdateDownloadJob` : consulter l'état d'un téléchargement.

Le dernier numéro de séquence accepté doit être conservé de manière persistante sous `%ProgramData%\Guardian\updates\sequence-state.json` afin de rejeter les manifestes plus anciens. La mémorisation persistante et l'historique (`Settings`, `UpdateHistory`) restent à finaliser ou à valider dans l'intégration.

Le téléchargement et l'installation atomiques, l'installateur privilégié, la conservation de l'ancienne version et le rollback doivent être vérifiés avec l'intégration complète du service avant de considérer le parcours de mise à jour comme achevé.

Les mises à jour de l'application elle-même sont vérifiées puis confiées à l'installateur ; le service en cours d'exécution ne remplace jamais ses propres binaires.

L'écran Mises à jour indique la capacité indisponible tant que `Updates:ManifestUri` n'est pas configurée et qu'un manifeste valide n'est pas publié.

**Sécurité de publication :** ne jamais déployer la clé de développement comme clé de publication.

## 8. Reste à faire

- Finaliser et intégrer `IUpdateService` (contrôle, téléchargement, installation et historique).
- Valider la persistance du dernier numéro de séquence accepté et l'historique (`Settings`, `UpdateHistory`).
- Finaliser l'intégration IPC avec le Développeur 4.
- Vérifier le parcours complet : manifeste signé, téléchargement, vérification, staging, installation privilégiée, conservation de l'ancienne version et rollback.
- Préparer l'outil et le workflow de publication GitHub Actions ; stocker la clé privée de publication dans les secrets de CI ou un coffre dédié, jamais dans Git.
- Définir l'URL `Updates:ManifestUri` et la clé publique de publication à utiliser en production.
