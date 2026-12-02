namespace Guardian.AI.Classification;

/// <summary>
/// Validated EMBER v2 feature row. Values must already use the exact EMBER
/// feature order, normalization, and hashing rules for <see cref="EmberV2FeatureSchema"/>.
/// </summary>
public sealed class EmberV2FeatureVector
{
    private readonly float[] _values;

    public string Sha256 { get; }

    public ReadOnlyMemory<float> Values => _values;

    public EmberV2FeatureVector(string sha256, ReadOnlySpan<float> values)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sha256);
        if (sha256.Length != 64 || !sha256.All(Uri.IsHexDigit))
        {
            throw new ArgumentException("SHA-256 must be 64 hexadecimal characters.", nameof(sha256));
        }

        if (values.Length != EmberV2FeatureSchema.FeatureCount)
        {
            throw new ArgumentException(
                $"EMBER v2 requires exactly {EmberV2FeatureSchema.FeatureCount} values; received {values.Length}.",
                nameof(values));
        }

        for (var index = 0; index < values.Length; index++)
        {
            if (!float.IsFinite(values[index]))
            {
                throw new ArgumentOutOfRangeException(nameof(values), $"Feature {index} is not finite.");
            }
        }

        Sha256 = sha256.ToLowerInvariant();
        _values = values.ToArray();
    }

    internal float[] CopyValues() => (float[])_values.Clone();
}
