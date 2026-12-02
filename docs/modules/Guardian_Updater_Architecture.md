# Guardian.Updater — Vérification des mises à jour signées

**Module :** `Guardian.Updater`
**Responsable :** Développeur 5 (Ange)
**Relecture supplémentaire :** obligatoire (module sensible)
**État :** temps 1 (noyau de vérification hors ligne) temps 2a (stockage versionné, installation atomique, retour arrière) et source GitHub Releases. Restent le service `IUpdateService`, la mémorisation de la séquence, l'outil de publication et l'IPC.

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

## 5. Installation et retour arrière (temps 2a)

**Magasin** (`ComponentStore`) : `{racine}/{Famille}/{Nom}/versions/{version}/{fichier}` et un pointeur `current.json`.
Le pointeur est remplacé par écriture d'un fichier temporaire puis substitution : il est toujours entier, même en cas de coupure.
Seules la version active et la précédente sont conservées.

**Installation** (`UpdateInstaller`), pour un composant d'un manifeste déjà authentifié :
1. Anti-downgrade (version plus ancienne refusée ; version identique = déjà à jour).
2. Téléchargement borné par la taille déclarée dans un dossier de transit.
3. Dépôt dans le dossier de version, puis **vérification taille + SHA-256 sur l'emplacement définitif** (pas de fenêtre entre contrôle et utilisation).
4. Bascule atomique du pointeur actif, puis purge des anciennes versions.

En cas d'échec à n'importe quelle étape, la version active reste inchangée et les fichiers partiels sont supprimés.
Une activation directe vers une version plus ancienne est aussi refusée par le magasin ; seul le **retour arrière** (un cran) y est autorisé.

Les mises à jour du composant `Application` ne sont pas appliquées par le service : elles sont confiées à l'installateur (le service ne remplace pas ses propres binaires).

**Source** (`IUpdateSource`) : le contenu fourni n'est jamais fiable avant vérification. `FileSystemUpdateSource` lit un dossier local
(publication hors ligne, tests) et refuse tout nom de fichier qui sortirait du dossier.

## 6. Hébergement : GitHub Releases (décision de l'équipe)

Chaque publication est une release GitHub contenant : `manifest.json`, `manifest.sig.json` et les fichiers des composants.
`HttpUpdateSource` lit `https://github.com/{propriétaire}/{dépôt}/releases/latest/download/{fichier}` (ou `.../releases/download/{tag}/{fichier}`),
sans passer par l'API GitHub (pas de limite de requêtes anonymes à 60 par heure).

**GitHub est un simple transport, non fiable.** Même un compte GitHub compromis ne peut pas faire installer un fichier :
il faudrait aussi la clé privée de signature. Garde-fous ajoutés quand même :

- HTTPS uniquement, port par défaut, aucun identifiant dans l'adresse.
- Serveurs autorisés (revérifiés à **chaque** redirection) : `github.com`, `release-assets.githubusercontent.com`
  et les anciens noms `objects.githubusercontent.com`, `github-releases.githubusercontent.com` (GitHub a déjà changé ce nom).
- Redirections suivies à la main, au plus 5 ; client HTTP sans cookies ni décompression automatique (`CreateHttpClient`).
- Taille annoncée comparée à la taille déclarée dans le manifeste ; le téléchargement est de toute façon borné par l'installateur.
- Les adresses de redirection portent des identifiants temporaires : jamais journalisées (seul le chemin l'est).
- **Aucun jeton dans l'application** : le dépôt de publication doit donc être **public** (ou un dépôt de publication dédié, distinct du code source).

Limites connues :
- Si une nouvelle release paraît entre le manifeste et un composant, l'empreinte ne correspond plus : échec propre, nouvelle tentative possible.
- Une indisponibilité de GitHub (des pannes de téléchargement de releases ont déjà été signalées) est un échec technique (`Failed`), jamais un rejet de sécurité ; le service réessaiera plus tard.

## 7. Reste à faire

- Mémorisation du dernier numéro de séquence accepté et de l'historique (`Settings`, `UpdateHistory`).
- Implémentation de `IUpdateService` (contrôle, installation, historique), journal d'audit et commandes IPC (avec Développeur 4).
- Outil de signature et de publication (workflow GitHub Actions ; clé privée dans les secrets, jamais dans Git).
