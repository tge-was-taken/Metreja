using System.Globalization;
using Metreja.Tool.Config;

namespace Metreja.Tool.Import;

/// <summary>
/// Profiling for Native AOT apps, which cannot load the CLR profiler: the app's own EventPipe writes a
/// .nettrace file (sampled stacks, GC and allocation events) that is converted to NDJSON after exit.
/// </summary>
internal static class AotSession
{
    private const ulong GcKeyword = 0x1;
    private const ulong ContentionKeyword = 0x4000;
    private const ulong ExceptionKeyword = 0x8000;
    private const ulong AllocationSamplingKeyword = 0x80000000000;

    /// <summary>
    /// The .nettrace path next to the session's NDJSON output; pid may be the {pid} token EventPipe expands.
    /// </summary>
    public static string GetTracePath(ProfilerConfig config, string pid)
    {
        var merged = Analysis.NdjsonMerger.ComputeMergedPath(config.Output.Path, config.SessionId);
        return Path.ChangeExtension(merged, null) + $"_{pid}.nettrace";
    }

    /// <summary>
    /// EventPipe startup configuration for the session's events. The trace path takes a {pid} token.
    /// </summary>
    public static Dictionary<string, string> BuildEnvironment(ProfilerConfig config)
    {
        var events = new HashSet<string>(config.Instrumentation.Events ?? [], StringComparer.OrdinalIgnoreCase);
        ulong keywords = 0;
        if (events.Overlaps(["gc_start", "gc_end", "gc_heap_stats"]))
            keywords |= GcKeyword;
        if (events.Contains("alloc_by_class"))
            keywords |= AllocationSamplingKeyword;
        if (events.Overlaps(["contention_start", "contention_end"]))
            keywords |= ContentionKeyword;
        if (events.Overlaps(["exception", "exception_stats"]))
            keywords |= ExceptionKeyword;

        var providers = new List<string>();
        if (events.Overlaps(["enter", "leave", "method_stats"]))
            providers.Add("Microsoft-DotNETCore-SampleProfiler:0:5");
        // Always enabled: module events carry the image load address used to resolve stack addresses
        providers.Add(string.Create(CultureInfo.InvariantCulture, $"Microsoft-Windows-DotNETRuntime:{keywords:X}:5"));

        return new Dictionary<string, string>
        {
            ["DOTNET_EnableEventPipe"] = "1",
            ["DOTNET_EventPipeOutputPath"] = GetTracePath(config, "{pid}"),
            ["DOTNET_EventPipeConfig"] = string.Join(',', providers),
        };
    }

    /// <summary>
    /// Converts a .nettrace from a Native AOT process to NDJSON at the output path.
    /// </summary>
    public static async Task<ImportResult> ImportNettraceAsync(
        string tracePath, string binaryPath, ProfilerConfig config, string outputPath, CancellationToken cancellationToken)
    {
        var symbols = ElfSymbolTable.Load(binaryPath);
        var trace = NettraceReader.Read(tracePath);
        var importer = new TraceImporter(config);
        var result = importer.ImportNettrace(trace, symbols);
        await importer.WriteAsync(outputPath, cancellationToken);
        return result;
    }

    /// <summary>
    /// Converts `perf script` text output to NDJSON at the output path.
    /// </summary>
    public static async Task<ImportResult> ImportPerfScriptAsync(
        string scriptPath, long sampleIntervalNs, ProfilerConfig config, string outputPath, CancellationToken cancellationToken)
    {
        var importer = new TraceImporter(config);
        var result = importer.ImportPerfScript(File.ReadLines(scriptPath), sampleIntervalNs);
        await importer.WriteAsync(outputPath, cancellationToken);
        return result;
    }
}
