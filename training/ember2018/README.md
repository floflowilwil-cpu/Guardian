# Parcours expérimental EMBER 2018

Ce dossier contient un vérificateur d'échantillon et un entraînement de contrôle fondés sur les caractéristiques EMBER v2 pré-calculées. Le modèle obtenu est un artefact expérimental séparé ; il ne remplace pas le schéma Guardian `guardian.static-pe.v1`, qui attend neuf caractéristiques.

## Vérifier un échantillon

Depuis PowerShell, le vérificateur lit uniquement la première ligne du shard indiqué et demande un score au modèle de référence :

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\validate_sample.py' `
  --jsonl 'C:\GuardianData\EMBER\extracted\ember2018\train_features_0.jsonl' `
  --model 'C:\GuardianData\EMBER\extracted\ember2018\ember_model_2018.txt'
```

Il vérifie la dimension 2 381, mais ce contrôle d'un seul exemple ne mesure pas les performances du modèle.

## Entraîner un petit modèle de contrôle

Le shard `train_features_0.jsonl` observé sur la machine contenait uniquement des lignes bénignes. Le script collecte donc un quota limité des deux étiquettes parmi les shards fournis, ignore `label=-1`, déduplique sur SHA-256, puis réalise une séparation déterministe 80/20 par hash. Il s'arrête dès qu'il a trouvé le quota des deux classes.

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\train_smoke.py' `
  --jsonl `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_0.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_1.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_2.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_3.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_4.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_5.jsonl' `
  --output 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-smoke.txt'
```

Par défaut, le script collecte 4 000 lignes uniques par classe. L'option `--per-class` permet de réduire ce quota si les ressources sont contraintes. Les fichiers de données et modèles restent hors du dépôt.

Les métriques sont exploratoires : les échantillons proviennent d'un petit sous-ensemble et la validation est séparée par hash. N'utilise pas ce résultat comme évaluation finale. `test_features.jsonl` doit rester réservé à l'évaluation finale.

## Vérification temporelle

Le score hash-held-out précédent est prometteur, mais les deux partitions viennent du même sous-ensemble. Pour mesurer plus prudemment la généralisation dans le temps, le script suivant parcourt intégralement les shards 0 à 4 et le shard 5 et effectue un échantillonnage reservoir uniforme par classe dans chaque partie. Le code d'entraînement EMBER indique que les lignes d'entraînement sont ordonnées chronologiquement selon `appeared` ; le script affiche également les périodes réellement sélectionnées et vérifie l'absence de SHA-256 communs. Le parcours lit séquentiellement les six shards d'entraînement, mais ne conserve en mémoire qu'un nombre limité de lignes pour chaque classe.

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\train_temporal_smoke.py' `
  --train-jsonl `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_0.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_1.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_2.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_3.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_4.jsonl' `
  --valid-jsonl 'C:\GuardianData\EMBER\extracted\ember2018\train_features_5.jsonl' `
  --output 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-temporal-full-range.txt'
```

Par défaut, ce contrôle utilise jusqu'à 10 000 exemples par classe pour l'apprentissage, 2 000 par classe pour la validation et jusqu'à 500 tours avec arrêt anticipé. Il reste exploratoire et ne consomme pas le jeu de test officiel.

## Candidat entraîné sur tous les shards étiquetés

Après sélection de 162 tours sur la validation temporelle, `train_full_candidate.py` compte les étiquettes puis vectorise les exemples étiquetés (`0` et `1`) des six shards de train dans une matrice `float32` mémoire mappée sur disque. Il exclut `label=-1`, entraîne sans ouvrir `test_features.jsonl`, et écrit un modèle ainsi que ses métadonnées. La matrice nécessite environ 5,7 Go pour les 600 000 exemples étiquetés observés, plus une marge de sécurité. Le script vérifie l'espace libre avant de créer son dossier de travail et refuse d'écraser tout dossier ou modèle existant.

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\train_full_candidate.py' `
  --train-jsonl `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_0.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_1.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_2.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_3.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_4.jsonl' `
    'C:\GuardianData\EMBER\extracted\ember2018\train_features_5.jsonl' `
  --work-dir 'C:\GuardianData\EMBER\full-training-matrix-v1' `
  --model-output 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train.txt'
```

Les 162 tours sont figés à partir de la validation temporelle précédente. Une fois ce candidat entraîné et sa sortie vérifiée, le fichier de test pourra être évalué une seule fois.

## Évaluation finale sur le test

À exécuter uniquement après avoir validé le modèle et ses métadonnées. Le script parcourt `test_features.jsonl` une fois en lots de 512, ignore `label=-1`, puis calcule ROC AUC, average precision et l'AUC ROC partielle standardisée jusqu'à 0,5 % de faux positifs. Il écrit un rapport agrégé séparé et refuse de l'écraser.

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\evaluate_ember_test.py' `
  --test-jsonl 'C:\GuardianData\EMBER\extracted\ember2018\test_features.jsonl' `
  --model 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train.txt' `
  --report 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train-test-report.json'
```

Ne modifie pas les paramètres du modèle à partir de ce résultat : le test officiel sert à mesurer le candidat final. Les scores du modèle ne sont pas calibrés en seuils d'action.

## Export vers ONNX

ONNXMLTools fournit un convertisseur LightGBM vers ONNX, et ONNX Runtime dispose d'une API C#. Le script d'export vérifie la structure ONNX et compare les probabilités Python et ONNX sur des exemples d'entraînement avant d'écrire le modèle. Il ne lit pas le jeu de test. Le dépôt ONNXMLTools documente Python 3.11–3.13 dans sa matrice CI; l'environnement Python 3.14 du parcours devra donc être validé par l'exécution de cette conversion.

```powershell
& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' -m pip install onnxmltools==1.16.0 onnxruntime==1.32.0

& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\export_onnx.py' `
  --model 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train.txt' `
  --sample-jsonl 'C:\GuardianData\EMBER\extracted\ember2018\train_features_1.jsonl' `
  --output 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train.onnx' `
  --report 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-onnx-parity.json'
```

L'export n'est qu'une étape d'intégration du modèle. Le produit devra encore calculer exactement les 2 381 caractéristiques EMBER v2 à partir du fichier PE. Le contrat `guardian.static-pe.v1` à neuf caractéristiques reste distinct.

## Contrat et scoreur C#

Guardian contient un type de vecteur EMBER v2 validé, un adaptateur ONNX Runtime CPU (`OnnxEmberV2MalwareModel`) et un premier port C# de l'extracteur (`EmberV2FeatureExtractor`). Le projet utilise PeNet 6.1.2 pour lire les structures PE. L'extracteur calcule les groupes octets, entropie, chaînes et les groupes PE à partir du fichier en mémoire; le hachage catégoriel suit MurmurHash3 signé et le score reste hors de `ThreatClassifier`.

Sur `C:\Windows\System32\where.exe`, les 2 381 valeurs C# correspondent au vecteur de référence à `1e-6` (écart maximal `4.77e-7`). Le score LightGBM est `0.02461722929`; le score C# ONNX est `0.02461719513`, soit un écart de `3.42e-8` face à une tolérance de `1e-5`. Cette vérification sur un seul PE confirme le flux d'inférence et la parité pour cet exemple, mais ne prouve pas encore la parité générale; compare aussi plusieurs fichiers, notamment des PE avec imports ordinaires et par ordinal, avant un usage en production. Le score demeure non calibré.

`IEmberV2DetectionService` est le contrat à injecter dans l'interface. `EmberV2ScanService` relie l'extraction C# au scoreur ONNX et renvoie le SHA-256, l'identifiant de schéma, la version du modèle et son score brut malveillant. `SignalKind` vaut `RawModelScore`, `IsCalibrated` vaut `false` et `CanBlockAutomatically` vaut `false`: l'interface peut présenter le score comme signal de détection et proposer une revue, mais ne doit pas le présenter comme une probabilité ou déclencher un blocage/quarantaine. Aucun seuil n'est défini. Ce service reste distinct de `ThreatClassifier`, qui utilise `guardian.static-pe.v1`.

```csharp
using var model = new OnnxEmberV2MalwareModel(
    @"C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train-dynamic.onnx");
IEmberV2DetectionService emberScanner = new EmberV2ScanService(model);
var result = await emberScanner.AnalyzeFileAsync(filePath, cancellationToken);

Console.WriteLine($"SHA-256: {result.Sha256}");
Console.WriteLine($"Modèle: {result.ModelVersion}; schéma: {result.SchemaId}");
Console.WriteLine($"Score brut malveillant: {result.RawMaliciousScore:F6}; calibré: {result.IsCalibrated}");
Console.WriteLine($"Signal: {result.SignalKind}; blocage automatique autorisé: {result.CanBlockAutomatically}");
```

### Comparer un vecteur C# au vecteur de référence

Le dépôt de données EMBER contient des caractéristiques pré-calculées, pas les fichiers PE originaux. Il faut donc fournir un fichier PE que tu possèdes et exécuter les deux extracteurs sur ce même fichier. La version LIEF 0.9.0 de référence date de 2018 et son paquet Windows vise Python 3.6; elle ne s'installe pas dans ton environnement Python 3.14. Pour une comparaison fidèle, crée un environnement Conda temporaire avec Python 3.6, `py-lief=0.9.0`, `numpy=1.18.1` et `scikit-learn=0.22.1`, versions disponibles ensemble pour Windows x64/Python 3.6. Puis récupère le dépôt Elastic EMBER. Le script charge directement `ember/features.py`, sans importer l'initialiseur du paquet ni ses dépendances annexes. Il ajoute un petit correctif en mémoire pour l'ancien alias `np.int`; il ne modifie pas le code EMBER.

```powershell
$sample = 'C:\chemin\vers\un-fichier-pe.exe'
conda create --name ember-reference --channel anaconda python=3.6 py-lief=0.9.0 numpy=1.18.1 scikit-learn=0.22.1

dotnet build 'C:\Users\USER\Guardian\tools\EmberV2VectorDump\EmberV2VectorDump.csproj' --configuration Debug
& 'C:\Users\USER\Guardian\tools\EmberV2VectorDump\bin\Debug\net10.0\EmberV2VectorDump.exe' `
  --file $sample `
  --output 'C:\GuardianData\EMBER\experiments\candidate-vector.json' `
  --model 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train-dynamic.onnx'

conda run --name ember-reference python `
  'C:\Users\USER\Guardian\training\ember2018\reference_vector.py' `
  --file $sample `
  --ember-source 'C:\chemin\vers\ember' `
  --output 'C:\GuardianData\EMBER\experiments\reference-vector.json'

& 'C:\GuardianData\EMBER\venv-lightgbm\Scripts\python.exe' `
  'C:\Users\USER\Guardian\training\ember2018\compare_vectors.py' `
  --reference 'C:\GuardianData\EMBER\experiments\reference-vector.json' `
  --candidate 'C:\GuardianData\EMBER\experiments\candidate-vector.json' `
  --tolerance 0.000001 `
  --lightgbm-model 'C:\GuardianData\EMBER\experiments\guardian-ember-v2-full-train.txt' `
  --score-tolerance 0.00001
```

Le comparateur refuse les SHA-256 différents, affiche les écarts par groupe et compare éventuellement le score ONNX au score LightGBM. Un résultat sans écart sur plusieurs PE représentatifs est requis avant le branchement au classificateur. Si un écart apparaît, commence par le groupe concerné; les causes probables sont le parsing LIEF contre PeNet, les valeurs d'énumération ou les imports par ordinal.

Le contrat machine lisible et les offsets des groupes sont dans `feature-schema-ember2018-v2.json`. Les offsets utilisés par C# sont dans `EmberV2FeatureSchema`. Ne fournis pas à ce modèle un vecteur issu de `StaticPeFeatureSchemaV1`.

Les caractéristiques et leur ordre suivent l'implémentation EMBER v2 : <https://github.com/elastic/ember/blob/master/ember/features.py>.
