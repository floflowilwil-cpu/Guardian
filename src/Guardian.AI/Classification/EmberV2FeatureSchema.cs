namespace Guardian.AI.Classification;

/// <summary>
/// Immutable input layout for the EMBER 2018 PE feature version 2 model.
/// This contract is separate from guardian.static-pe.v1.
/// </summary>
public static class EmberV2FeatureSchema
{
    public const string SchemaId = "ember-2018.pe.v2";
    public const int FeatureCount = 2381;

    public const int HistogramOffset = 0;
    public const int HistogramLength = 256;
    public const int ByteEntropyOffset = 256;
    public const int ByteEntropyLength = 256;
    public const int StringsOffset = 512;
    public const int StringsLength = 104;
    public const int GeneralOffset = 616;
    public const int GeneralLength = 10;
    public const int HeaderOffset = 626;
    public const int HeaderLength = 62;
    public const int SectionOffset = 688;
    public const int SectionLength = 255;
    public const int ImportsOffset = 943;
    public const int ImportsLength = 1280;
    public const int ExportsOffset = 2223;
    public const int ExportsLength = 128;
    public const int DataDirectoriesOffset = 2351;
    public const int DataDirectoriesLength = 30;
}
