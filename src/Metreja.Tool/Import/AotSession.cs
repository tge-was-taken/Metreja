using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using Metreja.Tool.Config;

namespace Metreja.Tool.Import;

/// <summary>
/// Profiling for Native AOT apps, which cannot load the CLR profiler. CPU samples come from the native sampler in
/// the profiler library, loaded into the app with LD_PRELOAD or DYLD_INSERT_LIBRARIES, or on Windows from
/// <see cref="WindowsSampler"/> in this process.
/// GC, allocation, exception and contention events come from the app's own EventPipe .nettrace. Both files are
/// converted to NDJSON after exit.
/// </summary>
internal static class AotSession
{
    public const uint DefaultSampleIntervalUs = 1000;

    private const ulong GcKeyword = 0x1;
    private const ulong ContentionKeyword = 0x4000;
    private const ulong ExceptionKeyword = 0x8000;
    private const ulong AllocationSamplingKeyword = 0x80000000000;

    /// <summary>
    /// The .nettrace path next to the session's NDJSON output; pid may be the {pid} token EventPipe expands.
    /// </summary>
    public static string GetTracePath(ProfilerConfig config, string pid) => GetOutputBase(config) + $"_{pid}.nettrace";

    /// <summary>
    /// The native sampler's output path; pid may be the {pid} token the sampler expands.
    /// </summary>
    public static string GetSamplePath(ProfilerConfig config, string pid) => GetOutputBase(config) + $"_{pid}.samples";

    public static bool WantsSamples(ProfilerConfig config) =>
        (config.Instrumentation.Events ?? []).Any(e => e is "enter" or "leave" or "method_stats");

    /// <summary>
    /// Environment for the app: sampler settings and the library preload on Linux and macOS, and an EventPipe
    /// startup configuration when the session wants runtime events. Windows samples with <see cref="StartOnWindows"/>.
    /// </summary>
    public static Dictionary<string, string> BuildEnvironment(ProfilerConfig config, string libraryPath, uint sampleIntervalUs)
    {
        var environment = new Dictionary<string, string>();
        if (WantsSamples(config) && !OperatingSystem.IsWindows())
        {
            environment["METREJA_SAMPLER_OUTPUT"] = GetSamplePath(config, "{pid}");
            environment["METREJA_SAMPLE_INTERVAL_US"] = sampleIntervalUs.ToString(CultureInfo.InvariantCulture);
            if (OperatingSystem.IsLinux())
                environment["LD_PRELOAD"] = AppendPath(Environment.GetEnvironmentVariable("LD_PRELOAD"), libraryPath, ' ');
            else if (OperatingSystem.IsMacOS())
                environment["DYLD_INSERT_LIBRARIES"] = AppendPath(Environment.GetEnvironmentVariable("DYLD_INSERT_LIBRARIES"), libraryPath, ':');
        }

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

        if (keywords != 0)
        {
            environment["DOTNET_EnableEventPipe"] = "1";
            environment["DOTNET_EventPipeOutputPath"] = GetTracePath(config, "{pid}");
            // Level 5 includes the module events that carry the image load address
            environment["DOTNET_EventPipeConfig"] = string.Create(CultureInfo.InvariantCulture, $"Microsoft-Windows-DotNETRuntime:{keywords:X}:5");
        }
        return environment;
    }

    /// <summary>
    /// Starts the app suspended, attaches the sampler when the session wants CPU samples, and resumes it.
    /// Wait for the sampler after the process exits so the sample file is complete.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static (Process Process, WindowsSampler? Sampler) StartOnWindows(ProfilerConfig config, string exePath,
        IEnumerable<string> arguments, IReadOnlyDictionary<string, string> environment, uint sampleIntervalUs)
    {
        WindowsSampler? sampler = null;
        var process = WindowsLauncher.Start(exePath, arguments, environment, pid =>
        {
            if (WantsSamples(config))
            {
                var path = GetSamplePath(config, pid.ToString(CultureInfo.InvariantCulture));
                sampler = WindowsSampler.Start(pid, Path.GetFullPath(exePath), path, sampleIntervalUs);
            }
        });
        return (process, sampler);
    }

    /// <summary>
    /// Converts sampler output and/or .nettrace files to NDJSON at the output path. All sample files come from the same
    /// executable and are merged, which short runs need to get a useful sample count. The trace may be null; with both,
    /// CPU samples come from the sampler files only.
    /// </summary>
    public static async Task<ImportResult> ImportAsync(
        IReadOnlyList<string>? samplePaths, string? tracePath, string binaryPath, ProfilerConfig config, string outputPath,
        CancellationToken cancellationToken)
    {
        using var symbols = SymbolTable.Load(binaryPath);
        var importer = new TraceImporter(config);
        var sampleCount = 0;
        if (samplePaths is { Count: > 0 })
            sampleCount += importer.ImportSamples(samplePaths.Select(SampleFile.Read), symbols).SampleCount;
        if (tracePath is not null)
            sampleCount += importer.ImportNettrace(NettraceReader.Read(tracePath), symbols, includeSamples: samplePaths is not { Count: > 0 }).SampleCount;
        await importer.WriteAsync(outputPath, cancellationToken);
        return new ImportResult(sampleCount, importer.EventCount);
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

    private static string GetOutputBase(ProfilerConfig config) =>
        Path.ChangeExtension(Analysis.NdjsonMerger.ComputeMergedPath(config.Output.Path, config.SessionId), null);

    private static string AppendPath(string? existing, string path, char separator) =>
        string.IsNullOrEmpty(existing) ? path : existing + separator + path;
}
