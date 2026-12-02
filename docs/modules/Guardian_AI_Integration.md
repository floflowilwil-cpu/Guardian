# Intégration des modèles IA Guardian

## Assistant conversationnel via API (tests)

EMBER est le classifieur de fichiers PE : il estime si un binaire ressemble à un logiciel malveillant. Il ne génère pas de conversation et reste inchangé. Pour accélérer les tests, l'assistant conversationnel utilise séparément l'API OpenAI Responses avec le modèle `gpt-6-luna`. Cette bascule ne remplace ni ne réentraîne le modèle EMBER.

Le service envoie une requête HTTPS à `POST https://api.openai.com/v1/responses`. Il transmet la question et jusqu'à 20 signaux récents, tronqués et explicitement considérés comme des données non fiables. La clé API vient de la variable d'environnement `Assistant__OpenAI__ApiKey`; elle ne doit jamais être inscrite dans `appsettings.json`, partagée avec le client Desktop ou commitée. Les échanges incluent des données Guardian et quittent donc la machine pour OpenAI. `store: false` est demandé pour les réponses API. Le modèle n'a aucun outil d'action et ne peut pas exécuter de commande ni modifier la machine.

### Configuration locale pour un test

Dans une fenêtre PowerShell, définir la clé sans la mettre dans une commande enregistrée, puis démarrer `Guardian.Service` depuis cette même fenêtre afin qu'il hérite de la variable :

```powershell
$secret = Read-Host 'Clé API OpenAI' -AsSecureString
$env:Assistant__OpenAI__ApiKey = [System.Net.NetworkCredential]::new('', $secret).Password
dotnet run --project 'C:\Users\USER\Guardian\src\Guardian.Service\Guardian.Service.csproj'
```

La variable ne vaut que pour cette fenêtre et ses processus enfants. Le service Windows déjà installé ne la reçoit pas automatiquement : pour le test, arrêter le service installé et lancer le processus depuis la fenêtre configurée. Ne pas activer l'assistant avec une clé partagée entre utilisateurs; pour le produit, la clé doit être fournie côté serveur via un secret protégé et le coût API doit être limité dans le projet OpenAI.

Le modèle et le nombre maximal de signaux sont configurables dans `Assistant:OpenAI:Model` et `Assistant:OpenAI:MaximumSignals`. La confiance retournée par Guardian est zéro/non calibrée et ne mesure pas la fiabilité du texte généré. L'API nécessite un projet OpenAI et une clé API; l'accès et le financement dépendent de l'organisation API. Certaines offres ChatGPT payantes peuvent donner droit à des crédits API après activation explicite; vérifier les conditions et le solde dans le tableau de bord API.

## Classifieur EMBER v2

1. `Guardian.Service` charge le fichier ONNX configuré par `AI:EmberV2ModelPath` au démarrage.
2. `Guardian.Desktop` envoie un chemin de fichier au service par le Named Pipe authentifié.
3. Le service borne la taille du fichier, extrait le vecteur EMBER v2 et calcule le score avec ONNX Runtime.
4. Il retourne l'empreinte, le schéma, la version du modèle et le score brut. Le score n'est pas calibré et ne déclenche aucune quarantaine ni aucun blocage automatique.

Pour activer cette fonction, placer le modèle ONNX validé dans un répertoire accessible en lecture au compte de service Guardian, puis définir `AI:EmberV2ModelPath` dans la configuration du service, par exemple via la variable d'environnement Windows `AI__EmberV2ModelPath`. Redémarrer ensuite le service. Si le fichier manque ou si la valeur est vide, le service démarre sans l'endpoint EMBER; l'interface indique que le modèle n'est pas configuré.

La commande **Analyser avec EMBER v2** apparaît dans le Centre des menaces et analyse le chemin de la menace sélectionnée. La commande **Corréler les signaux** construit un graphe à partir des événements système et réseau récents observés par le service.

## Réseau et IPC

L'écran Réseau affiche les connexions TCP actives lues dans la table Windows. L'attribution processus et la réputation d'adresse ne sont pas évaluées. Les commandes sont traitées par le dispatcher IPC existant; aucune seconde instance de serveur IPC n'est créée. La quarantaine de l'interface passe également par le service.
