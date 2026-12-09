using System.Globalization;

namespace Metreja.Tool.Import;

internal sealed record RawSample(long Tid, long TsNs, ulong[] Addresses);

/// <summary>
/// Stack samples written by the native sampler (METREJA_SAMPLER_OUTPUT): a header with the interval and the main
/// module's load address and path, then one "s &lt;tid&gt; &lt;tsNs&gt; &lt;hex address&gt;..." line per sample, innermost frame first.
/// </summary>
internal sealed class SampleFile
{
    private const string Signature = "metreja-samples";

    public int ProcessId { get; private set; }
    public long IntervalNs { get; private set; } = 1_000_000;
    public ulong ModuleBase { get; private set; }
    public string ModulePath { get; private set; } = "";
    public List<RawSample> Samples { get; } = [];

    public static bool IsSampleFile(string path)
    {
        using var reader = new StreamReader(path);
        return reader.ReadLine()?.StartsWith(Signature, StringComparison.Ordinal) == true;
    }

    public static SampleFile Read(string path) => Parse(File.ReadLines(path), path);

    internal static SampleFile Parse(IEnumerable<string> lines, string path)
    {
        var file = new SampleFile();
        var first = true;
        foreach (var line in lines)
        {
            if (first)
            {
                if (!line.StartsWith(Signature, StringComparison.Ordinal))
                    throw new InvalidDataException($"{path} is not a Metreja sample file");
                first = false;
                continue;
            }

            var fields = line.Split(' ', 3);
            switch (fields[0])
            {
                case "pid" when fields.Length >= 2:
                    file.ProcessId = int.Parse(fields[1], CultureInfo.InvariantCulture);
                    break;
                case "interval-us" when fields.Length >= 2:
                    file.IntervalNs = long.Parse(fields[1], CultureInfo.InvariantCulture) * 1000;
                    break;
                case "module" when fields.Length == 3:
                    file.ModuleBase = ulong.Parse(fields[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    file.ModulePath = fields[2];
                    break;
                case "s":
                    // A sample cut short by process exit is dropped
                    if (TryParseSample(line, out var sample))
                        file.Samples.Add(sample);
                    break;
            }
        }
        if (first)
            throw new InvalidDataException($"{path} is empty");
        return file;
    }

    private static bool TryParseSample(string line, out RawSample sample)
    {
        sample = null!;
        var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 4
            || !long.TryParse(fields[1], CultureInfo.InvariantCulture, out var tid)
            || !long.TryParse(fields[2], CultureInfo.InvariantCulture, out var tsNs))
        {
            return false;
        }
        var addresses = new ulong[fields.Length - 3];
        for (var i = 0; i < addresses.Length; i++)
        {
            if (!ulong.TryParse(fields[i + 3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out addresses[i]))
                return false;
        }
        sample = new RawSample(tid, tsNs, addresses);
        return true;
    }
}
