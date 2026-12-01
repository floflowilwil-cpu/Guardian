# Intégration du modèle EMBER v2

## Chemin d'exécution

1. `Guardian.Service` charge le fichier ONNX configuré par `AI:EmberV2ModelPath` au démarrage.
2. `Guardian.Desktop` envoie un chemin de fichier au service par le Named Pipe authentifié.
3. Le service borne la taille du fichier, extrait le vecteur EMBER v2 et calcule le score avec ONNX Runtime.
4. Il retourne l'empreinte, le schéma, la version du modèle et le score brut. Le score n'est pas calibré et ne déclenche aucune quarantaine ni aucun blocage automatique.

Pour activer cette fonction, placer le modèle ONNX validé dans un répertoire accessible en lecture au compte de service Guardian, puis définir `AI:EmberV2ModelPath` dans la configuration du service, par exemple via la variable d'environnement Windows `AI__EmberV2ModelPath`. Redémarrer ensuite le service. Si le fichier manque ou si la valeur est vide, le service démarre sans l'endpoint EMBER; l'interface affiche que le modèle n'est pas configuré.

La commande **Analyser avec EMBER v2** apparaît dans le Centre des menaces et analyse le chemin de la menace sélectionnée. La commande **Corréler les signaux** construit un graphe à partir des événements système et réseau récents que le service a effectivement collectés. Les liens fondés sur une valeur de corrélation partagée sont indiqués avec leur preuve; une simple proximité temporelle n'est qu'une observation à faible confiance.

## Réseau

L'écran Réseau affiche l'inventaire réel des connexions TCP actives lu dans la table de connexions Windows. Les adresses distantes sont agrégées pour l'affichage. L'attribution processus, la réputation d'adresse, DNS/TLS passifs et les modifications du pare-feu ne sont pas prétendues disponibles par cette première source; l'interface indique donc que les connexions suspectes ne sont pas évaluées.

## Interface et IPC

Les commandes sont déclarées dans `Guardian.Contracts.Ipc.IpcCommandType` et traitées par le dispatcher existant : `AnalyzeEmberFile`, `CorrelateRecentSignals`, `GetActiveNetworkConnections`, `CheckForUpdates`, `DownloadUpdate` et `GetUpdateDownloadJob`. Aucune seconde instance de serveur IPC n'est créée. La quarantaine de l'interface utilise aussi les commandes IPC du service.
