using Metreja.IntegrationTests.Infrastructure;
using Metreja.Tool.Config;
using Metreja.Tool.Import;

namespace Metreja.IntegrationTests.Tests;

public class PerfScriptImportTests
{
    // Three samples 100 us apart on one thread: Outer>Middle>Inner, Outer>Middle>Inner, Outer>Middle
    private const string PerfScript = """
        4242  100.000000: 
        	    7f0000001010 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Inner+0x10 (/app/Metreja.AotTestApp)
        	    7f0000002020 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Middle+0x20 (/app/Metreja.AotTestApp)
        	    7f0000003030 S_P_CoreLib_System_Number__Int32ToDecStr+0x5 (/app/Metreja.AotTestApp)
        	    7f0000004040 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Outer+0x30 (/app/Metreja.AotTestApp)
        	    7f0000005050 __libc_start_main+0x80 (/usr/lib/libc.so.6)

        4242  100.000100: 
        	    7f0000001010 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Inner+0x10 (/app/Metreja.AotTestApp)
        	    7f0000002020 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Middle+0x20 (/app/Metreja.AotTestApp)
        	    7f0000004040 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Outer+0x30 (/app/Metreja.AotTestApp)

        4242  100.000200: 
        	    7f0000002020 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Middle+0x20 (/app/Metreja.AotTestApp)
        	    7f0000004040 Metreja_AotTestApp_Metreja_AotTestApp_Workload__Outer+0x30 (/app/Metreja.AotTestApp)

        """;

    [Fact]
    public async Task ImportPerfScript_SynthesizesCallsAndStats()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "metreja-test-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var scriptPath = Path.Combine(tempDir, "perf.script");
            var outputPath = Path.Combine(tempDir, "trace.ndjson");
            await File.WriteAllTextAsync(scriptPath, PerfScript);
            var config = new ProfilerConfig
            {
                SessionId = "perf01",
                Instrumentation = new InstrumentationConfig
                {
                    Events = ["enter", "leave", "method_stats"],
                    Includes = [new FilterRule { Level = "assembly", Pattern = "Metreja.AotTestApp" }],
                    Excludes = DefaultFilters.Excludes,
                },
            };

            var result = await AotSession.ImportPerfScriptAsync(scriptPath, 100_000, config, outputPath, CancellationToken.None);
            var events = await TraceParser.ParseAsync(outputPath);

            Assert.Equal(3, result.SampleCount);
            Assert.Equal(
                ["Outer", "Middle", "Inner"],
                events.OfType<EnterEvent>().Where(e => e is not LeaveEvent).Select(e => e.M));

            var leaves = events.OfType<LeaveEvent>().ToDictionary(e => e.M);
            Assert.Equal(200_000, leaves["Inner"].DeltaNs);
            Assert.Equal(300_000, leaves["Middle"].DeltaNs);
            Assert.Equal(300_000, leaves["Outer"].DeltaNs);
            Assert.Equal(2, leaves["Inner"].Depth);

            var stats = events.OfType<MethodStatsEvent>().ToDictionary(e => e.M);
            Assert.Equal(200_000, stats["Inner"].TotalSelfNs);
            Assert.Equal(100_000, stats["Middle"].TotalSelfNs);
            Assert.Equal(0, stats["Outer"].TotalSelfNs);
            Assert.Equal("Workload", stats["Inner"].Cls);
            Assert.Equal("Metreja.AotTestApp", stats["Inner"].Ns);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
