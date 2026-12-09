using System.CommandLine;
using Metreja.Tool.Analysis;
using Metreja.Tool.Config;
using Metreja.Tool.Import;

namespace Metreja.Tool.Commands;

public static class ImportCommand
{
    public static Command Create()
    {
        var sessionOption = SharedOptions.SessionOption();

        var traceArgument = new Argument<string>("trace")
        {
            Description = "EventPipe .nettrace file, or `perf script -F tid,time,ip,sym` output with --perf"
        };

        var binaryOption = new Option<string?>("--binary")
        {
            Description = "Native AOT executable that wrote the trace (its symbols, or binary.dbg, resolve stack addresses)"
        };

        var perfOption = new Option<bool>("--perf")
        {
            Description = "Read `perf script` text output instead of a .nettrace file"
        };

        var intervalOption = new Option<double>("--sample-interval-us")
        {
            Description = "Sampling interval of the perf recording in microseconds (perf record -F 10000 is 100)",
            DefaultValueFactory = _ => 100
        };

        var outputOption = new Option<string?>("--output", "-o")
        {
            Description = "Output NDJSON path (default: the session's merged output path)"
        };

        var command = new Command("import", "Convert a Native AOT trace (EventPipe .nettrace or perf script) to session NDJSON");
        command.Options.Add(sessionOption);
        command.Options.Add(binaryOption);
        command.Options.Add(perfOption);
        command.Options.Add(intervalOption);
        command.Options.Add(outputOption);
        command.Arguments.Add(traceArgument);

        command.SetAction(async (parseResult, cancellationToken) =>
        {
            var session = parseResult.GetValue(sessionOption)!;
            var tracePath = parseResult.GetValue(traceArgument)!;
            var binaryPath = parseResult.GetValue(binaryOption);
            var perf = parseResult.GetValue(perfOption);

            if (!EventReader.ValidateFileExists(tracePath, "Trace"))
                return 1;

            var manager = ConfigManager.Default;
            if (!File.Exists(manager.GetSessionPath(session)))
            {
                Console.Error.WriteLine($"Error: Session '{session}' not found at {manager.GetSessionPath(session)}");
                return 1;
            }
            var config = await manager.LoadConfigAsync(session);
            var outputPath = parseResult.GetValue(outputOption)
                ?? NdjsonMerger.ComputeMergedPath(config.Output.Path, session);

            try
            {
                ImportResult result;
                if (perf)
                {
                    var intervalNs = (long)(parseResult.GetValue(intervalOption) * 1000);
                    result = await AotSession.ImportPerfScriptAsync(tracePath, intervalNs, config, outputPath, cancellationToken);
                }
                else
                {
                    if (binaryPath is null)
                    {
                        Console.Error.WriteLine("Error: --binary is required to resolve stack addresses in a .nettrace file");
                        return 1;
                    }
                    if (!EventReader.ValidateFileExists(binaryPath, "Binary"))
                        return 1;
                    result = await AotSession.ImportNettraceAsync(tracePath, binaryPath, config, outputPath, cancellationToken);
                }

                Console.Error.WriteLine($"Imported {result.SampleCount} stack samples into {result.EventCount} events: {outputPath}");
                return 0;
            }
            catch (InvalidDataException ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                return 1;
            }
        });

        return command;
    }
}
