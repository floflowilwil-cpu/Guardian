# Guardian — Guide de l'interface

Ce guide décrit les écrans de `Guardian.Desktop`, les parcours principaux, les raccourcis clavier et les règles d'accessibilité. Il sert de référence pour la démonstration et pour les tests manuels.

> L'interface ne réalise **aucune opération privilégiée** : elle envoie des demandes au service Guardian (IPC) et affiche l'état reçu. Le service, via la politique de sécurité, décide.

## 1. Structure d'une fenêtre

| Zone | Contenu |
|---|---|
| Barre de titre | Logo, nom, boutons Réduire / Agrandir / Fermer |
| Bandeau | Identité « Détecter. Protéger. Réagir. » et accès rapides |
| Navigation (gauche) | Un onglet par écran, icône colorée, pastille rouge pour les notifications non lues |
| Page (droite) | Contenu de l'onglet sélectionné |
| Barre de statut | Rappels : protection complète, performances, vie privée |

## 2. Écrans

| Onglet | Rôle | Remarques |
|---|---|---|
| Accueil | État global (Protégé / dégradé / arrêté), lancement d'une analyse rapide ou complète | Données du service ; démo signalée si le service est absent |
| Analyse | Analyse rapide, complète ou personnalisée, progression, annulation | Les dossiers exclus (Paramètres) n'apparaissent pas dans les résultats |
| Protection | État des modules de protection | |
| Menaces | Liste des détections, détails, mise en quarantaine | |
| Quarantaine | Restaurer ou supprimer un élément | La restauration ne remplace jamais un fichier existant |
| Sandbox | Disponibilité de l'analyse dynamique, limites, analyse d'un fichier, analyse statique par IA | Sandbox indisponible tant qu'Hyper-V n'est pas utilisable ; le fichier n'est jamais exécuté sur le poste |
| Réseau | Connexions actives et suspectes | Données réelles dépendantes de `Guardian.Network` (non livré) |
| Système | Aperçu du système | |
| Rapports | Historique des analyses, export CSV / HTML | Ne contient que des compteurs, aucun chemin |
| Chronologie | Analyses, menaces, alertes et actions du service, du plus récent au plus ancien, avec filtres | Les actions viennent du journal d'audit du service (rafraîchi toutes les 30 s) ; aucun chemin de fichier ni nom d'utilisateur n'est affiché |
| Notifications | Historique des alertes, marquage lu / non lu | Le mode silencieux ne compte que les gravités moyennes et plus |
| IA Assistant | Questions à l'assistant local | |
| Paramètres | Thème, langue, mode silencieux, mode hors ligne, exclusions, analyse planifiée, état des moteurs | |

## 3. Parcours principaux

**Lancer une analyse** : Accueil → « Analyse rapide » ou « Analyse complète » (ou onglet Analyse pour une analyse personnalisée) → progression → résultat dans Menaces et Rapports.

**Traiter une menace** : Menaces → sélectionner → « Mettre en quarantaine » → l'élément apparaît dans Quarantaine → « Restaurer » ou « Supprimer ».

**Planifier une analyse** : Paramètres → « Analyse planifiée » → activer → fréquence (quotidienne ou hebdomadaire), jour, heure, type → la prochaine exécution s'affiche. Elle se lance seule tant que Guardian est ouvert et n'interrompt jamais une analyse en cours.

**Exclure un dossier** : Paramètres → « Exclusions d'analyse » → « Ajouter un dossier... ». Refus automatique pour la racine d'un lecteur et pour le dossier Windows.

**Consulter les alertes** : onglet Notifications (pastille rouge = non lues) → cliquer une notification la marque comme lue ; « Tout marquer comme lu » et « Effacer » en haut.

## 4. Raccourcis clavier

| Raccourci | Action |
|---|---|
| `Ctrl` + `1` … `9` | Ouvrir l'onglet correspondant (dans l'ordre du menu) |
| `Ctrl` + `,` | Ouvrir les Paramètres |
| `Tab` / `Maj` + `Tab` | Passer au contrôle suivant / précédent |
| `Entrée` ou `Espace` | Activer le bouton ou l'interrupteur sélectionné |

## 5. Accessibilité

- **Focus visible** : un anneau cyan entoure le contrôle actif au clavier (boutons, onglets, interrupteurs).
- **Noms accessibles** : les onglets, boutons de fenêtre et actions principales ont un nom lisible par un lecteur d'écran (`AutomationProperties.Name`).
- **Thèmes** : clair, sombre ou automatique (selon Windows).
- **Langues** : français et anglais, changement immédiat sans redémarrage.
- **Couleur** : un état n'est jamais indiqué par la couleur seule ; il est toujours accompagné d'un libellé ou d'une icône.

## 6. Branchements aux autres modules

| Fonction de l'interface | Module branché | Comportement si absent |
|---|---|---|
| Assistant IA | Service, commande IPC `AskAssistant` (John, Florent) | Service arrêté : assistant de repli en mode démo (signalé) ; service présent mais assistant indisponible : message explicite |
| Chronologie (actions) | Service, commande IPC `GetAuditEvents` (John) | Liste vide |
| Base de signatures | `SignatureProviderLoader` (Iness) | Signatures intégrées seulement : journal + « définitions obsolètes » + notification |
| Analyse statique par IA | `EmberV2ScanService` (Florent) | Modèle absent : message clair, bouton inactif |

Emplacements des fichiers (surchargeables pour les tests) :

| Fichier | Emplacement par défaut | Variable d'environnement |
|---|---|---|
| Base de signatures | `%ProgramData%\Guardian\signatures\guardian-signatures.json` | `GUARDIAN_SIGNATURES` |
| Modèle EMBER v2 | `%ProgramData%\Guardian\models\guardian-ember-v2.onnx` | `GUARDIAN_EMBER_MODEL` |

Le score de l'analyse IA est un **score brut non calibré** : il n'est jamais présenté comme une probabilité et ne déclenche aucune action.

## 7. Limites connues

- Le graphe de relations des menaces n'est pas disponible (dépend du module IA).
- La mise à jour signée (`Guardian.Updater`) n'est pas branchée : le noyau de vérification existe, pas encore le téléchargement.
- La quarantaine passe encore par le client local ; la bascule vers les commandes IPC du service reste à valider avec John.
- La vue Réseau n'affiche de vraies données qu'après livraison de `Guardian.Network`.
- Les exclusions sont appliquées à l'affichage des résultats ; l'application côté moteur de scan et leur audit relèvent du module Scanner.
- La planification ne s'exécute que lorsque l'application est ouverte.

## 8. Tests

- Logique d'interface : `tests/Guardian.Desktop.Tests` (exclusions, planification, notifications, chronologie, signatures, modèle IA).
- Service de notifications : `tests/Guardian.UnitTests/Notifications`.
- Vérification manuelle recommandée avant la démo : parcours du §3, navigation au clavier du §4, bascule clair / sombre et FR / EN.
