using System.Diagnostics;
using Metreja.IntegrationTests.Infrastructure;
using Metreja.Tool.Analysis;
using Metreja.Tool.Config;
using Metreja.Tool.Import;

namespace Metreja.IntegrationTests.Tests;

/// <summary>
/// Publishes Metreja.AotTestApp with Native AOT, profiles it through EventPipe and imports the trace.
/// </summary>
public sealed class NativeAotProfilingFixture : IAsyncLifetime
{
    public string TempDir { get; } = Path.Combine(Path.GetTempPath(), "metreja-aot-" + Guid.NewGuid().ToString("N")[..8]);

    public List<TraceEvent> Events { get; private set; } = [];

    public string OutputPath => Path.Combine(TempDir, "trace.ndjson");

    public async Task InitializeAsync()
    {
        if (NativeAotFactAttribute.SkipReason is not null)
            return;

        Directory.CreateDirectory(TempDir);
        var root = ProfilerPrerequisites.FindSolutionRoot();
        var publishDir = Path.Combine(TempDir, "publish");
        await RunAsync("dotnet", $"publish \"{Path.Combine(root, "test", "Metreja.AotTestApp")}\" -c Release -o \"{publishDir}\"", TimeSpan.FromMinutes(5));

        var config = new ProfilerConfig
        {
            SessionId = "aot001",
            Metadata = new MetadataConfig { Scenario = "native-aot" },
            Instrumentation = new InstrumentationConfig
            {
                Events = ["enter", "leave", "method_stats", "gc_start", "gc_end", "gc_heap_stats", "alloc_by_class"],
                Includes = [new FilterRule { Level = "assembly", Pattern = "Metreja.AotTestApp" }],
                Excludes = DefaultFilters.Excludes,
            },
            Output = new OutputConfig { Path = Path.Combine(TempDir, "{sessionId}_{pid}.ndjson") },
        };

        var binary = Path.Combine(publishDir, "Metreja.AotTestApp");
        var psi = new ProcessStartInfo(binary) { UseShellExecute = false, RedirectStandardOutput = true };
        foreach (var (name, value) in AotSession.BuildEnvironment(config))
            psi.Environment[name] = value;
        using var process = Process.Start(psi)!;
        await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.Equal(0, process.ExitCode);

        var tracePath = AotSession.GetTracePath(config, process.Id.ToString(System.Globalization.CultureInfo.InvariantCulture));
        await AotSession.ImportNettraceAsync(tracePath, binary, config, OutputPath, CancellationToken.None);
        Events = await TraceParser.ParseAsync(OutputPath);
    }

    public Task DisposeAsync()
    {
        if (Directory.Exists(TempDir))
            Directory.Delete(TempDir, recursive: true);
        return Task.CompletedTask;
    }

    private static async Task RunAsync(string fileName, string arguments, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(timeout);
        await process.WaitForExitAsync(cts.Token);
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"{fileName} {arguments} failed:\n{await stdout}\n{await stderr}");
    }
}

/// <summary>
/// Native AOT symbol resolution reads ELF, so these tests run on Linux, once (in the net11.0 test run).
/// </summary>
public sealed class NativeAotFactAttribute : FactAttribute
{
    public static string? SkipReason { get; } =
        !OperatingSystem.IsLinux() ? "Native AOT import reads ELF symbols (Linux only)"
        : Environment.Version.Major != 11 ? "Runs once, in the net11.0 test run"
        : null;

    public NativeAotFactAttribute()
    {
        Skip = SkipReason;
    }
}

public class NativeAotProfilingTests(NativeAotProfilingFixture fixture) : IClassFixture<NativeAotProfilingFixture>
{
    [NativeAotFact]
    public void Import_ResolvesSampledCallPath()
    {
        var stats = fixture.Events.OfType<MethodStatsEvent>().ToDictionary(e => $"{e.Cls}.{e.M}");

        // EventPipe suspends threads at safe points (mostly P/Invoke transitions here), so self time lands
        // on Main rather than the Inner loop; only the resolved names and inclusive time are checked
        Assert.Contains("Program.Main", stats.Keys);
        Assert.All(stats.Values, s => Assert.Equal("Metreja.AotTestApp", s.Asm));
        Assert.Equal("Metreja.AotTestApp", stats["Program.Main"].Ns);
        Assert.True(stats["Program.Main"].TotalInclusiveNs > 300_000_000, "expected most of the 500 ms run in Main");
    }

    [NativeAotFact]
    public void Import_BalancesEnterAndLeavePerThread()
    {
        foreach (var thread in fixture.Events.OfType<EnterEvent>().GroupBy(e => e.Tid))
        {
            var depth = 0;
            foreach (var e in thread)
            {
                if (e is LeaveEvent)
                {
                    depth--;
                    Assert.Equal(depth, e.Depth);
                }
                else
                {
                    Assert.Equal(depth, e.Depth);
                    depth++;
                }
            }
            Assert.Equal(0, depth);
        }
    }

    [NativeAotFact]
    public void Import_MapsGcAndAllocationEvents()
    {
        var gcStarts = fixture.Events.OfType<GcEvent>().Where(e => e.Event == "gc_start").ToList();
        Assert.Contains(gcStarts, e => e.Reason == "induced" && e.Gen2 == true);
        Assert.Contains(fixture.Events, e => e.Event == "gc_end");
        Assert.Contains(fixture.Events, e => e is GcHeapStatsEvent);

        var strings = fixture.Events.OfType<AllocByClassEvent>().Where(e => e.ClassName == "System.String").Sum(e => e.Count);
        Assert.True(strings > 1000, $"expected thousands of sampled string allocations, got {strings}");
    }

    [NativeAotFact]
    public async Task Hotspots_ReadsImportedTrace()
    {
        var output = new StringWriter();
        var exitCode = await HotspotsAnalyzer.AnalyzeAsync(fixture.OutputPath, 5, 0, "self", [], "text", output);

        Assert.Equal(0, exitCode);
        Assert.Contains("Metreja.AotTestApp.Workload.Inner", output.ToString(), StringComparison.Ordinal);
    }
}
