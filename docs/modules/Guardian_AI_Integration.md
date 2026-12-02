# Intégration des modèles IA Guardian

## Assistant conversationnel local

EMBER est un classifieur de fichiers PE : il estime si un binaire ressemble à un logiciel malveillant. Il ne génère pas de conversation. L'assistant de chat utilise séparément un modèle de langage GGUF exécuté localement par llama.cpp. Il n'existe plus de réponse conversationnelle de secours prédéfinie : si llama.cpp ou le modèle manque, Guardian affiche l'erreur réelle.

Le service appelle `POST http://127.0.0.1:8080/v1/chat/completions`, l'API de chat compatible OpenAI de llama.cpp. L'alias configuré est `Assistant:LlamaCpp:Model` (par défaut `guardian-assistant`). Les signaux récents sont transmis comme données non fiables et ne peuvent déclencher aucune action système. Le serveur est limité à la boucle locale pour empêcher l'envoi des données de sécurité vers un hôte distant.

### Installation et démarrage Windows

Dans PowerShell, installer llama.cpp et télécharger le modèle GGUF instruct Q4_K_M de 4 milliards de paramètres (2 497 280 640 octets). Le téléchargement direct peut reprendre après une interruption :

```powershell
winget install --id ggml.llamacpp --exact --source winget
$modelDir = 'C:\GuardianData\LLM'
New-Item -ItemType Directory -Path $modelDir -Force | Out-Null
$modelPath = Join-Path $modelDir 'Qwen3-4B-Q4_K_M.gguf'
curl.exe --fail --location --retry 8 --retry-all-errors --retry-delay 5 --progress-bar -C - --output $modelPath 'https://huggingface.co/ggml-org/Qwen3-4B-GGUF/resolve/2f3b082b1356a6123f7ed71e65aea340da25d53c/Qwen3-4B-Q4_K_M.gguf'
if ($LASTEXITCODE -ne 0 -or (Get-Item $modelPath).Length -ne 2497280640) { throw 'Le modèle est incomplet; relancez curl avec les mêmes paramètres pour reprendre le téléchargement.' }
$llamaPackage = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Directory | Where-Object Name -Like 'ggml.llamacpp*' | Select-Object -First 1
& (Join-Path $llamaPackage.FullName 'llama-server.exe') --model $modelPath --host 127.0.0.1 --port 8080 --alias guardian-assistant -c 4096
```

Laisser cette fenêtre ouverte pendant l'utilisation. Vérifier l'API dans un second PowerShell :

```powershell
$body = @{ model = 'guardian-assistant'; stream = $false; messages = @(@{ role = 'user'; content = 'Réponds simplement : prêt' }) } | ConvertTo-Json -Depth 5
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8080/v1/chat/completions' -ContentType 'application/json' -Body $body
```

Après le démarrage du serveur, redémarrer `GuardianService`. Si un autre GGUF est choisi, fournir son chemin à `llama serve -m <chemin-modele.gguf>` et garder l'alias `guardian-assistant`, ou modifier `Assistant__LlamaCpp__Model` pour qu'il corresponde à `--alias`. Le service Windows rejoint llama.cpp par loopback; le modèle n'a pas besoin d'être installé dans le profil du compte de service.

Le Qwen3 4B Q4_K_M est un choix de départ qui tient mieux dans la mémoire disponible qu'un modèle 8B; la mémoire d'inférence s'ajoute aux 2,5 Go de poids. Les modèles GGUF sont téléchargés séparément de Guardian. La confiance retournée par Guardian est zéro/non calibrée et ne mesure pas la fiabilité du texte généré.

## Classifieur EMBER v2

1. `Guardian.Service` charge le fichier ONNX configuré par `AI:EmberV2ModelPath` au démarrage.
2. `Guardian.Desktop` envoie un chemin de fichier au service par le Named Pipe authentifié.
3. Le service borne la taille du fichier, extrait le vecteur EMBER v2 et calcule le score avec ONNX Runtime.
4. Il retourne l'empreinte, le schéma, la version du modèle et le score brut. Le score n'est pas calibré et ne déclenche aucune quarantaine ni aucun blocage automatique.

Pour activer cette fonction, placer le modèle ONNX validé dans un répertoire accessible en lecture au compte de service Guardian, puis définir `AI:EmberV2ModelPath` dans la configuration du service, par exemple via la variable d'environnement Windows `AI__EmberV2ModelPath`. Redémarrer ensuite le service. Si le fichier manque ou si la valeur est vide, le service démarre sans l'endpoint EMBER; l'interface indique que le modèle n'est pas configuré.

La commande **Analyser avec EMBER v2** apparaît dans le Centre des menaces et analyse le chemin de la menace sélectionnée. La commande **Corréler les signaux** construit un graphe à partir des événements système et réseau récents observés par le service.

## Réseau et IPC

L'écran Réseau affiche les connexions TCP actives lues dans la table Windows. L'attribution processus et la réputation d'adresse ne sont pas évaluées. Les commandes sont traitées par le dispatcher IPC existant; aucune seconde instance de serveur IPC n'est créée. La quarantaine de l'interface passe également par le service.
