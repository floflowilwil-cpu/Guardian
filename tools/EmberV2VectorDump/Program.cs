using System.Text.Json;
using Guardian.AI.Classification;
using PeNet;
using PeNet.Header.Pe;

if ((args.Length != 4 && args.Length != 6) || args[0] != "--file" || args[2] != "--output" ||
    (args.Length == 6 && args[4] != "--model"))
{
    Console.Error.WriteLine("Usage: EmberV2VectorDump --file <pe-file> --output <new-json-path> [--model <model.onnx>]");
    return 2;
}

var path = Path.GetFullPath(args[1]);
var outputPath = Path.GetFullPath(args[3]);
var modelPath = args.Length == 6 ? Path.GetFullPath(args[5]) : null;
var bytes = await File.ReadAllBytesAsync(path);
var vector = new EmberV2FeatureExtractor().Extract(bytes);
EmberV2ScanResult? inference = null;
if (modelPath is not null)
{
    using var model = new OnnxEmberV2MalwareModel(modelPath);
    inference = await new EmberV2ScanService(model).AnalyzeFileAsync(path);
}

object? diagnostics = null;
if (PeFile.TryParse(bytes, out var parsed) && parsed?.ImageNtHeaders is { } nt)
{
    var sections = parsed.ImageSectionHeaders ?? [];
    var entryPoint = nt.OptionalHeader.AddressOfEntryPoint;
    var entrySection = sections.FirstOrDefault(section =>
        entryPoint >= section.VirtualAddress &&
        entryPoint < (ulong)section.VirtualAddress + Math.Max(section.VirtualSize, section.SizeOfRawData));
    diagnostics = new
    {
        coff_timestamp = nt.FileHeader.TimeDateStamp,
        size_of_image = nt.OptionalHeader.SizeOfImage,
        entry_point_rva = entryPoint,
        entry_section = entrySection?.Name ?? string.Empty,
        sections = sections.Select(section => new
        {
            name = section.Name,
            virtual_size = section.VirtualSize,
            raw_size = section.SizeOfRawData,
            entropy = SectionEntropy(bytes, section),
            characteristics = section.CharacteristicsResolved
        }),
        imports = (parsed.ImportedFunctions ?? []).Select(import => new
        {
            dll = import.DLL,
            name = import.Name,
            hint = import.Hint,
            iat_offset = import.IATOffset
        })
    };
}
var result = new
{
    schema_id = EmberV2FeatureSchema.SchemaId,
    sha256 = vector.Sha256,
    // Promote each Single to Double before JSON serialization so the JSON number
    // preserves the exact binary32 value for comparison with NumPy float32 output.
    features = vector.Values.ToArray().Select(value => (double)value).ToArray(),
    diagnostics,
    inference
};
await using (var destination = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
{
    await JsonSerializer.SerializeAsync(destination, result);
}
return 0;

static double SectionEntropy(byte[] bytes, ImageSectionHeader section)
{
    var offset = (long)section.PointerToRawData;
    var length = (long)Math.Min(section.VirtualSize, section.SizeOfRawData);
    if (length <= 0 || offset < 0 || offset + length > bytes.Length) return 0;
    var counts = new int[256];
    for (var i = (int)offset; i < offset + length; i++) counts[bytes[i]]++;
    double entropy = 0;
    foreach (var count in counts)
    {
        if (count == 0) continue;
        var p = count / (double)length;
        entropy -= p * Math.Log2(p);
    }
    return entropy;
}
