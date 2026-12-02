using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using PeNet;
using PeNet.Header.Pe;

namespace Guardian.AI.Classification;

/// <summary>
/// Extracts the EMBER 2018 v2 static feature vector from a PE byte buffer.
/// This implementation is an initial C# port; production use is gated on
/// vector parity against the archived EMBER/LIEF 0.9.0 reference extractor.
/// </summary>
public sealed class EmberV2FeatureExtractor
{
    private const int EntropyWindow = 2048;
    private const int EntropyStep = 1024;

    public EmberV2FeatureVector Extract(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty) throw new ArgumentException("File content cannot be empty.", nameof(input));
        var bytes = input.ToArray();
        var features = new float[EmberV2FeatureSchema.FeatureCount];
        var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        AddNormalizedByteHistogram(bytes, features.AsSpan(0, 256));
        AddByteEntropyHistogram(bytes, features.AsSpan(256, 256));
        AddStringFeatures(bytes, features.AsSpan(512, 104));

        if (PeFile.TryParse(bytes, out var pe) && pe?.ImageNtHeaders is { } nt)
        {
            AddPeFeatures(bytes, pe, nt, features);
        }
        else
        {
            features[616] = bytes.Length;
        }

        return new EmberV2FeatureVector(sha256, features);
    }

    private static void AddNormalizedByteHistogram(byte[] bytes, Span<float> output)
    {
        foreach (var value in bytes) output[value]++;
        Normalize(output);
    }

    private static void AddByteEntropyHistogram(byte[] bytes, Span<float> output)
    {
        var windows = bytes.Length < EntropyWindow ? 1 : ((bytes.Length - EntropyWindow) / EntropyStep) + 1;
        Span<int> coarse = stackalloc int[16];
        Span<int> full = stackalloc int[16];
        for (var window = 0; window < windows; window++)
        {
            var start = bytes.Length < EntropyWindow ? 0 : window * EntropyStep;
            var length = bytes.Length < EntropyWindow ? bytes.Length : EntropyWindow;
            coarse.Clear();
            full.Clear();
            for (var i = start; i < start + length; i++)
            {
                var value = bytes[i];
                coarse[value >> 4]++;
                full[value >> 4]++;
            }

            double entropy = 0;
            for (var i = 0; i < coarse.Length; i++)
            {
                if (coarse[i] == 0) continue;
                var p = (double)coarse[i] / EntropyWindow;
                entropy -= p * Math.Log2(p);
            }
            var entropyBin = Math.Min(15, (int)(entropy * 4));
            for (var i = 0; i < full.Length; i++) output[entropyBin * 16 + i] += full[i];
        }
        Normalize(output);
    }

    private static void AddStringFeatures(byte[] bytes, Span<float> output)
    {
        var printable = new int[96];
        var strings = 0;
        var currentLength = 0;
        var totalPrintable = 0;
        for (var i = 0; i <= bytes.Length; i++)
        {
            var value = i < bytes.Length ? bytes[i] : (byte)0;
            if (i < bytes.Length && value is >= 0x20 and <= 0x7f)
            {
                currentLength++;
            }
            else
            {
                if (currentLength >= 5)
                {
                    strings++;
                    var runStart = i - currentLength;
                    for (var j = runStart; j < i; j++) printable[bytes[j] - 0x20]++;
                    totalPrintable += currentLength;
                }
                currentLength = 0;
            }
        }

        output[0] = strings;
        output[1] = strings == 0 ? 0 : (float)totalPrintable / strings;
        output[2] = totalPrintable;
        double entropy = 0;
        if (totalPrintable > 0)
        {
            for (var i = 0; i < printable.Length; i++)
            {
                output[3 + i] = (float)printable[i] / totalPrintable;
                if (printable[i] == 0) continue;
                var p = (double)printable[i] / totalPrintable;
                entropy -= p * Math.Log2(p);
            }
        }
        output[99] = (float)entropy;
        output[100] = CountAsciiIgnoreCase(bytes, "c:\\");
        output[101] = CountAsciiIgnoreCase(bytes, "http://") + CountAsciiIgnoreCase(bytes, "https://");
        output[102] = CountAsciiIgnoreCase(bytes, "HKEY_");
        output[103] = CountAsciiIgnoreCase(bytes, "MZ");
    }

    private static void AddPeFeatures(byte[] bytes, PeFile pe, ImageNtHeaders nt, float[] output)
    {
        var fileHeader = nt.FileHeader;
        var optional = nt.OptionalHeader;
        var sections = pe.ImageSectionHeaders ?? [];
        var imports = pe.ImportedFunctions ?? [];
        var exports = pe.ExportedFunctions ?? [];
        var directories = optional.DataDirectory ?? [];

        var general = output.AsSpan(616, 10);
        general[0] = bytes.Length;
        // LIEF's Binary.virtual_size represents the mapped image size (SizeOfImage),
        // rather than the sum of section VirtualSize fields.
        general[1] = optional.SizeOfImage;
        general[2] = pe.ImageDebugDirectory?.Length > 0 ? 1 : 0;
        general[3] = exports.Length;
        general[4] = imports.Length;
        general[5] = pe.ImageRelocationDirectory?.Length > 0 ? 1 : 0;
        general[6] = pe.ImageResourceDirectory is null ? 0 : 1;
        general[7] = pe.IsAuthenticodeSigned ? 1 : 0;
        general[8] = pe.ImageTlsDirectory is null ? 0 : 1;
        general[9] = fileHeader.NumberOfSymbols;

        var header = output.AsSpan(626, 62);
        header[0] = fileHeader.TimeDateStamp;
        HashTokens(header.Slice(1, 10), [EnumToken(fileHeader.Machine)]);
        HashTokens(header.Slice(11, 10), EnumTokens(fileHeader.CharacteristicsResolved));
        HashTokens(header.Slice(21, 10), [EnumToken(optional.Subsystem)]);
        HashTokens(header.Slice(31, 10), EnumTokens(optional.DllCharacteristics));
        HashTokens(header.Slice(41, 10), [EnumToken(optional.Magic)]);
        var optionalValues = new float[]
        {
            optional.MajorImageVersion, optional.MinorImageVersion, optional.MajorLinkerVersion,
            optional.MinorLinkerVersion, optional.MajorOperatingSystemVersion, optional.MinorOperatingSystemVersion,
            optional.MajorSubsystemVersion, optional.MinorSubsystemVersion, optional.SizeOfCode,
            optional.SizeOfHeaders, optional.SizeOfHeapCommit
        };
        optionalValues.CopyTo(header[51..]);

        AddSectionFeatures(bytes, pe, sections, optional.AddressOfEntryPoint, output.AsSpan(688, 255));
        AddImportFeatures(imports, output.AsSpan(943, 1280));
        HashTokens(output.AsSpan(2223, 128), exports.Where(e => !string.IsNullOrEmpty(e.Name)).Select(e => e.Name!));
        var dirs = output.AsSpan(2351, 30);
        for (var i = 0; i < Math.Min(15, directories.Length); i++)
        {
            dirs[2 * i] = directories[i].Size;
            dirs[(2 * i) + 1] = directories[i].VirtualAddress;
        }
    }

    private static void AddSectionFeatures(byte[] bytes, PeFile pe, ImageSectionHeader[] sections, uint entryPoint, Span<float> output)
    {
        var entry = sections.FirstOrDefault(s => entryPoint >= s.VirtualAddress && entryPoint < (ulong)s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData));
        var entryName = entry?.Name ?? string.Empty;
        var props = sections.Select(s => SectionProperties(s.Characteristics)).ToArray();
        output[0] = sections.Length;
        output[1] = sections.Count(s => s.SizeOfRawData == 0);
        output[2] = sections.Count(s => string.IsNullOrEmpty(s.Name));
        output[3] = sections.Where((_, i) => props[i].Contains("MEM_READ") && props[i].Contains("MEM_EXECUTE")).Count();
        output[4] = props.Count(p => p.Contains("MEM_WRITE"));
        HashPairs(output.Slice(5, 50), sections.Select(s => (s.Name, (double)s.SizeOfRawData)));
        HashPairs(output.Slice(55, 50), sections.Select(s => (s.Name, SectionEntropy(bytes, s))));
        HashPairs(output.Slice(105, 50), sections.Select(s => (s.Name, (double)s.VirtualSize)));
        // EMBER v2 passes this scalar string as a sample to FeatureHasher instead
        // of wrapping it in a one-item token list. FeatureHasher consequently
        // iterates the section name one character at a time; preserve that behavior.
        HashTokens(output.Slice(155, 50), entryName.Select(character => character.ToString()));
        HashTokens(output.Slice(205, 50), sections.SelectMany((s, i) => s.Name == entryName ? props[i] : []));
    }

    private static void AddImportFeatures(ImportFunction[] imports, Span<float> output)
    {
        var libraries = imports.Select(i => i.DLL ?? string.Empty).Where(s => s.Length > 0).Select(s => s.ToLowerInvariant()).Distinct().ToArray();
        HashTokens(output[..256], libraries);
        HashTokens(output[256..], imports.Select(i =>
        {
            var functionName = string.IsNullOrEmpty(i.Name) ? "ordinal" + i.Hint : i.Name;
            return (i.DLL ?? string.Empty).ToLowerInvariant() + ":" + functionName;
        }));
    }

    private static string[] SectionProperties(ScnCharacteristicsType value)
    {
        var names = Enum.GetValues<ScnCharacteristicsType>()
            .Where(flag => flag != 0 && value.HasFlag(flag))
            .Select(flag => ToLiefToken(flag.ToString()))
            .ToArray();
        return names;
    }

    private static string[] EnumTokens(IEnumerable<string>? values) => values?.Select(ToLiefToken).ToArray() ?? [];
    private static string[] EnumTokens<T>(T flags) where T : struct, Enum =>
        Enum.GetValues<T>().Where(flag => Convert.ToUInt64(flag) != 0 && flags.HasFlag(flag)).Select(EnumToken).ToArray();
    private static string EnumToken<T>(T value) where T : struct, Enum
    {
        if (value is MagicType magic)
        {
            return magic switch
            {
                MagicType.Bit32 => "PE32",
                MagicType.Bit64 => "PE32_PLUS",
                MagicType.Rom => "ROM",
                _ => "UNKNOWN"
            };
        }
        return ToLiefToken(value.ToString());
    }

    private static string ToLiefToken(string value)
    {
        if (value.StartsWith("Align", StringComparison.Ordinal) && value.EndsWith("Bytes", StringComparison.Ordinal))
        {
            return "ALIGN_" + value[5..^5] + "BYTES";
        }

        var b = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (i > 0 && char.IsUpper(c) && (char.IsLower(value[i - 1]) || (i + 1 < value.Length && char.IsLower(value[i + 1])))) b.Append('_');
            b.Append(char.ToUpperInvariant(c));
        }
        return b.ToString();
    }

    private static double SectionEntropy(byte[] bytes, ImageSectionHeader section)
    {
        var offset = (long)section.PointerToRawData;
        // LIEF 0.9.0 exposes section content truncated to VirtualSize when that
        // is smaller than the on-disk raw size; EMBER computes entropy on content.
        var length = (long)Math.Min(section.VirtualSize, section.SizeOfRawData);
        if (length <= 0 || offset < 0 || offset + length > bytes.Length) return 0;
        Span<int> counts = stackalloc int[256];
        for (var i = (int)offset; i < offset + length; i++) counts[bytes[i]]++;
        double entropy = 0;
        for (var i = 0; i < counts.Length; i++)
        {
            if (counts[i] == 0) continue;
            var p = counts[i] / (double)length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static void HashPairs(Span<float> output, IEnumerable<(string Key, double Value)> pairs)
    {
        foreach (var pair in pairs) AddHashed(output, pair.Key, (float)pair.Value);
    }

    private static void HashTokens(Span<float> output, IEnumerable<string> tokens)
    {
        foreach (var token in tokens) AddHashed(output, token, 1);
    }

    private static void AddHashed(Span<float> output, string token, float value)
    {
        var hash = MurmurHash3(Encoding.UTF8.GetBytes(token));
        var magnitude = hash == int.MinValue ? 0x80000000u : (uint)Math.Abs(hash);
        var bucket = (int)(magnitude % (uint)output.Length);
        output[bucket] += hash >= 0 ? value : -value;
    }

    private static int MurmurHash3(ReadOnlySpan<byte> data)
    {
        const uint c1 = 0xcc9e2d51, c2 = 0x1b873593;
        uint h = 0;
        var blocks = data.Length / 4;
        for (var i = 0; i < blocks; i++)
        {
            uint k = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(i * 4, 4));
            k *= c1; k = BitOperations.RotateLeft(k, 15); k *= c2;
            h ^= k; h = BitOperations.RotateLeft(h, 13); h = (h * 5) + 0xe6546b64;
        }
        uint tail = 0;
        var remaining = data[(blocks * 4)..];
        if (remaining.Length >= 3) tail ^= (uint)remaining[2] << 16;
        if (remaining.Length >= 2) tail ^= (uint)remaining[1] << 8;
        if (remaining.Length >= 1) { tail ^= remaining[0]; tail *= c1; tail = BitOperations.RotateLeft(tail, 15); tail *= c2; h ^= tail; }
        h ^= (uint)data.Length;
        h ^= h >> 16; h *= 0x85ebca6b; h ^= h >> 13; h *= 0xc2b2ae35; h ^= h >> 16;
        return unchecked((int)h);
    }

    private static void Normalize(Span<float> values)
    {
        var total = 0f;
        foreach (var value in values) total += value;
        if (total <= 0) return;
        for (var i = 0; i < values.Length; i++) values[i] /= total;
    }

    private static int CountAsciiIgnoreCase(byte[] bytes, string text)
    {
        var needle = Encoding.ASCII.GetBytes(text);
        var count = 0;
        for (var i = 0; i <= bytes.Length - needle.Length; i++)
        {
            var matches = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (char.ToLowerInvariant((char)bytes[i + j]) == char.ToLowerInvariant((char)needle[j])) continue;
                matches = false; break;
            }
            if (matches) count++;
        }
        return count;
    }
}
