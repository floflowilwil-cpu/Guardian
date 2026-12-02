namespace Guardian.AI.Classification;

/// <summary>
/// Runs EMBER v2 extraction and inference for a file, returning the model's raw
/// malicious-class score without turning it into a Guardian verdict.
/// </summary>
public sealed class EmberV2ScanService : IEmberV2DetectionService
{
    private readonly EmberV2FeatureExtractor _extractor;
    private readonly IEmberV2MalwareModel _model;

    public EmberV2ScanService(IEmberV2MalwareModel model, EmberV2FeatureExtractor? extractor = null)
    {
        ArgumentNullException.ThrowIfNull(model);
        _model = model;
        _extractor = extractor ?? new EmberV2FeatureExtractor();
    }

    /// <summary>
    /// Extracts EMBER v2 features from a file and evaluates them with the ONNX
    /// model. The returned score is raw and is not a calibrated probability.
    /// </summary>
    public async Task<EmberV2ScanResult> AnalyzeFileAsync(
        string filePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        cancellationToken.ThrowIfCancellationRequested();

        var bytes = await File.ReadAllBytesAsync(filePath, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        var features = _extractor.Extract(bytes);
        var score = _model.PredictMaliciousScore(features);
        if (!double.IsFinite(score) || score < 0.0 || score > 1.0)
        {
            throw new InvalidDataException("EMBER v2 returned an invalid malicious-class score.");
        }

        return new EmberV2ScanResult(
            features.Sha256,
            EmberV2FeatureSchema.SchemaId,
            _model.ModelVersion,
            score,
            IsCalibrated: false);
    }
}

/// <summary>
/// Raw EMBER v2 inference output. This is an active model signal, not a calibrated
/// probability or a Guardian verdict, and it does not authorize an automated action.
/// </summary>
public sealed record EmberV2ScanResult(
    string Sha256,
    string SchemaId,
    string ModelVersion,
    double RawMaliciousScore,
    bool IsCalibrated)
{
    /// <summary>Describes the interpretation currently supported by this result.</summary>
    public string SignalKind => "RawModelScore";

    /// <summary>Whether this result may be used to block or quarantine automatically.</summary>
    public bool CanBlockAutomatically => false;
}
