namespace Guardian.AI.Classification;

/// <summary>
/// Application-facing contract for extracting EMBER v2 features and scoring a PE file.
/// </summary>
public interface IEmberV2DetectionService
{
    /// <summary>
    /// Analyzes a file and returns its raw EMBER malicious-class score.
    /// The score is not calibrated and must not drive automatic blocking.
    /// </summary>
    Task<EmberV2ScanResult> AnalyzeFileAsync(
        string filePath,
        CancellationToken cancellationToken = default);
}
