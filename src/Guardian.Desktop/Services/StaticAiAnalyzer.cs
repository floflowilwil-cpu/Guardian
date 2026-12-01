using System.IO;
using Guardian.AI.Classification;
using Guardian.Desktop.Infrastructure;

namespace Guardian.Desktop.Services;

/// <summary>Score brut du modèle d'analyse statique (non calibré).</summary>
/// <param name="ModelVersion">Version du modèle utilisé.</param>
/// <param name="RawScore">Score brut de la classe « malveillant », entre 0 et 1. Ce n'est pas une probabilité.</param>
public sealed record StaticAiResult(string ModelVersion, double RawScore);

/// <summary>
/// Analyse statique par modèle d'IA d'un exécutable Windows. Le fichier est seulement lu, jamais exécuté.
/// Le résultat est un signal à confirmer : il ne doit jamais déclencher d'action automatique.
/// </summary>
public interface IStaticAiAnalyzer
{
    /// <summary>Vrai si le modèle est présent et chargé.</summary>
    bool IsAvailable { get; }

    /// <summary>Explication lisible de l'état du modèle.</summary>
    string StatusMessage { get; }

    /// <summary>Analyse un fichier ; lève <see cref="InvalidOperationException"/> si le modèle n'est pas disponible.</summary>
    Task<StaticAiResult> AnalyzeAsync(string filePath, CancellationToken ct = default);
}

/// <summary>
/// Branche le module EMBER v2 de Guardian.AI (extraction de caractéristiques PE + modèle ONNX).
/// Le modèle est cherché dans %ProgramData%\Guardian\models\guardian-ember-v2.onnx, ou à l'emplacement
/// donné par la variable d'environnement GUARDIAN_EMBER_MODEL. Chargement paresseux, à la première utilisation.
/// </summary>
public sealed class EmberStaticAiAnalyzer : IStaticAiAnalyzer, IDisposable
{
    public const string ModelPathVariable = "GUARDIAN_EMBER_MODEL";

    private readonly string _modelPath;
    private readonly object _gate = new();
    private bool _loaded;
    private OnnxEmberV2MalwareModel? _model;
    private EmberV2ScanService? _service;
    private string _loadMessage = string.Empty;

    public EmberStaticAiAnalyzer(string? modelPath = null)
    {
        _modelPath = modelPath ?? DefaultModelPath;
    }

    public static string DefaultModelPath
    {
        get
        {
            var fromEnvironment = Environment.GetEnvironmentVariable(ModelPathVariable);
            return !string.IsNullOrWhiteSpace(fromEnvironment)
                ? fromEnvironment
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "Guardian", "models", "guardian-ember-v2.onnx");
        }
    }

    public bool IsAvailable
    {
        get
        {
            EnsureLoaded();
            return _service is not null;
        }
    }

    public string StatusMessage
    {
        get
        {
            EnsureLoaded();
            return _loadMessage;
        }
    }

    public async Task<StaticAiResult> AnalyzeAsync(string filePath, CancellationToken ct = default)
    {
        EnsureLoaded();
        var service = _service ?? throw new InvalidOperationException(_loadMessage);

        var result = await service.AnalyzeFileAsync(filePath, ct).ConfigureAwait(false);
        return new StaticAiResult(result.ModelVersion, result.RawMaliciousScore);
    }

    public void Dispose() => _model?.Dispose();

    private void EnsureLoaded()
    {
        lock (_gate)
        {
            if (_loaded)
            {
                return;
            }

            _loaded = true;
            try
            {
                if (!File.Exists(_modelPath))
                {
                    _loadMessage = Loc.T("Modèle IA introuvable. Placez guardian-ember-v2.onnx dans le dossier Guardian\\models de ProgramData.");
                    return;
                }

                _model = new OnnxEmberV2MalwareModel(_modelPath);
                _service = new EmberV2ScanService(_model);
                _loadMessage = Loc.T("Modèle IA chargé.");
            }
            catch (Exception ex)
            {
                AppLog.Write(ex, "Chargement du modèle EMBER");
                _loadMessage = Loc.T("Le modèle IA n'a pas pu être chargé.");
            }
        }
    }
}
