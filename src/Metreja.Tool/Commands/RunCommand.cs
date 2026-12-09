using System.CommandLine;
using System.Diagnostics;
using System.Globalization;
using Metreja.Tool.Analysis;
using Metreja.Tool.Config;
using Metreja.Tool.Import;

namespace Metreja.Tool.Commands;

public static class RunCommand
{
    public static Command Create()
    {
        var sessionOption = SharedOptions.SessionOption();

        var detachOption = new Option<bool>("--detach")
        {
            Description = "Launch and return immediately (for GUI/long-running apps)"
        };

        var aotOption = new Option<bool>("--aot")
        {
            Description = "Profile a Native AOT app: sampled stacks from the native sampler, runtime events from EventPipe"
        };

        var intervalOption = new Option<uint>("--sample-interval-us")
        {
            Description = "Sampling interval for --aot in microseconds",
            DefaultValueFactory = _ => AotSession.DefaultSampleIntervalUs
        };

        var exeArgument = new Argument<string>("exe-path")
        {
            Description = "Path to the executable to profile"
        };

        var extraArgsArgument = new Argument<string[]>("extra-args")
        {
            Description = "Additional arguments passed to the executable",
            Arity = ArgumentArity.ZeroOrMore
        };

        var command = new Command("run", "Launch an executable with profiler environment variables attached");
        command.Options.Add(sessionOption);
        command.Options.Add(detachOption);
        command.Options.Add(aotOption);
        command.Options.Add(intervalOption);
        command.Arguments.Add(exeArgument);
        command.Arguments.Add(extraArgsArgument);

        command.SetAction(async (parseResult, cancellationToken) =>
        {
            var session = parseResult.GetValue(sessionOption)!;
            var detach = parseResult.GetValue(detachOption);
            var aot = parseResult.GetValue(aotOption);
            var exePath = parseResult.GetValue(exeArgument)!;
            var extraArgs = parseResult.GetValue(extraArgsArgument) ?? [];

            // 1. Resolve profiler DLL (for --aot it holds the sampler)
            var absoluteDllPath = ProfilerLocator.ResolveProfilerPath();
            if (absoluteDllPath is null)
                return 1;

            DebugLog.Write("run", $"profiler: {absoluteDllPath}{(aot ? " (Native AOT sampler)" : "")}");

            // 2. Resolve session config and make output path absolute
            var manager = ConfigManager.Default;
            var configPath = manager.GetSessionPath(session);
            if (!File.Exists(configPath))
            {
                Console.Error.WriteLine($"Error: Session '{session}' not found at {configPath}");
                return 1;
            }

            await manager.EnsureAbsoluteOutputPathAsync(session);
            var config = await manager.LoadConfigAsync(session);

            var absoluteConfigPath = Path.GetFullPath(configPath);

            DebugLog.Write("run", $"config: {absoluteConfigPath}");
            DebugLog.Write("run", $"output: {config.Output.Path}");
            DebugLog.Write("run", $"events: [{string.Join(", ", config.Instrumentation.Events ?? [])}]");
            DebugLog.Write("run", $"includes: {config.Instrumentation.Includes.Count} rules, excludes: {config.Instrumentation.Excludes.Count} rules");

            // 3. Resolve exe path
            string resolvedExePath;
            var isBareName = !Path.IsPathRooted(exePath)
                && !exePath.Contains(Path.DirectorySeparatorChar)
                && !exePath.Contains(Path.AltDirectorySeparatorChar);

            if (isBareName)
            {
                // Bare command name (e.g. "dotnet") — let Process.Start resolve from PATH
                resolvedExePath = exePath;
            }
            else
            {
                resolvedExePath = Path.GetFullPath(exePath);
                if (!File.Exists(resolvedExePath))
                {
                    Console.Error.WriteLine($"Error: Executable not found at {resolvedExePath}");
                    return 1;
                }
            }

            // 4. Create ProcessStartInfo with profiler env vars
            var psi = new ProcessStartInfo
            {
                FileName = resolvedExePath,
                Arguments = string.Join(' ', extraArgs),
                UseShellExecute = false
            };
            var aotEnvironment = aot
                ? AotSession.BuildEnvironment(config, absoluteDllPath, parseResult.GetValue(intervalOption))
                : [];
            if (aot)
            {
                // The sampler and EventPipe write into the output directory but do not create it
                Directory.CreateDirectory(Path.GetDirectoryName(AotSession.GetSamplePath(config, "0"))!);
                foreach (var (name, value) in aotEnvironment)
                {
                    DebugLog.Write("run", $"{name}={value}");
                    psi.Environment[name] = value;
                }
            }
            else
            {
                psi.Environment["CORECLR_ENABLE_PROFILING"] = "1";
                psi.Environment["CORECLR_PROFILER"] = MetrejaConstants.ProfilerClsid;
                psi.Environment["CORECLR_PROFILER_PATH"] = absoluteDllPath;
                psi.Environment["METREJA_CONFIG"] = absoluteConfigPath;
            }

            if (aot && detach && OperatingSystem.IsWindows() && AotSession.WantsSamples(config))
            {
                Console.Error.WriteLine("Error: On Windows metreja itself samples the app, so --detach cannot be used with --aot CPU sampling.");
                return 1;
            }

            // 5. Launch
            DebugLog.Write("run", $"launching: {resolvedExePath} {string.Join(' ', extraArgs)}");
            Process process;
            WindowsSampler? sampler = null;
            try
            {
                if (aot && OperatingSystem.IsWindows())
                    (process, sampler) = AotSession.StartOnWindows(config, resolvedExePath, extraArgs, aotEnvironment, parseResult.GetValue(intervalOption));
                else
                    process = Process.Start(psi)!;
            }
            catch (InvalidOperationException ex) when (aot)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                return 1;
            }
            catch (System.ComponentModel.Win32Exception ex)
            {
                var message = ex.NativeErrorCode switch
                {
                    2 or 3 => $"Error: Executable '{exePath}' not found. Ensure it exists or is on your PATH.",
                    5 => $"Error: Access denied when trying to run '{exePath}'.",
                    _ => $"Error: Failed to start '{exePath}': {ex.Message}"
                };
                Console.Error.WriteLine(message);
                return 1;
            }

            if (process == null)
            {
                Console.Error.WriteLine("Error: Failed to start process.");
                return 1;
            }

            if (detach)
            {
                Console.WriteLine($"Launched with PID {process.Id}");
                if (aot)
                {
                    var pid = process.Id.ToString(CultureInfo.InvariantCulture);
                    var trace = AotSession.WantsSamples(config) ? AotSession.GetSamplePath(config, pid) : AotSession.GetTracePath(config, pid);
                    Console.WriteLine($"After it exits: metreja import {trace} -s {session} --binary {resolvedExePath}");
                }
                return 0;
            }

            DebugLog.Write("run", $"PID {process.Id} started, waiting for exit...");
            await process.WaitForExitAsync(cancellationToken);
            DebugLog.Write("run", $"PID {process.Id} exited with code {process.ExitCode}");
            var processExitCode = process.ExitCode;
            if (OperatingSystem.IsWindows())
                sampler?.WaitForExit();

            if (aot)
                return await ImportAotTraceAsync(config, process.Id, resolvedExePath, cancellationToken) ? processExitCode : 1;

            // 6. Auto-merge output files
            try
            {
                var outputTemplate = config.Output.Path;
                var sessionFiles = NdjsonMerger.FindSessionOutputFiles(outputTemplate, session);

                if (sessionFiles.Length > 1)
                {
                    var mergedPath = NdjsonMerger.ComputeMergedPath(outputTemplate, session);
                    DebugLog.Write("run", $"Merging {sessionFiles.Length} output files into {mergedPath}");

                    var mergeResult = await NdjsonMerger.MergeFilesAsync(sessionFiles, mergedPath, cancellationToken);

                    DebugLog.Write("run", $"Merged {mergeResult.EventCount} events, {mergeResult.SkippedCount} skipped");
                    Console.Error.WriteLine($"Merged {sessionFiles.Length} trace files into {Path.GetFileName(mergedPath)}");

                    foreach (var file in sessionFiles)
                    {
                        try { File.Delete(file); }
                        catch (Exception ex) { DebugLog.Write("run", $"Failed to delete {file}: {ex.Message}"); }
                    }
                }
                else if (sessionFiles.Length == 1)
                {
                    var mergedPath = NdjsonMerger.ComputeMergedPath(outputTemplate, session);
                    if (!string.Equals(Path.GetFullPath(mergedPath), Path.GetFullPath(sessionFiles[0]), StringComparison.OrdinalIgnoreCase))
                    {
                        DebugLog.Write("run", $"Renaming single output file to {mergedPath}");
                        File.Move(sessionFiles[0], mergedPath, overwrite: true);
                    }
                }
                else
                {
                    DebugLog.Write("run", "No output files found for session");
                    Console.Error.WriteLine("Warning: The app wrote no trace. If it is a Native AOT app, run it with --aot.");
                }
            }
            catch (Exception ex)
            {
                DebugLog.Write("run", $"Auto-merge failed: {ex.Message}");
                Console.Error.WriteLine($"Warning: Auto-merge failed: {ex.Message}");
            }

            return processExitCode;
        });

        return command;
    }

    private static async Task<bool> ImportAotTraceAsync(ProfilerConfig config, int pid, string exePath, CancellationToken cancellationToken)
    {
        var pidText = pid.ToString(CultureInfo.InvariantCulture);
        var samplePath = AotSession.GetSamplePath(config, pidText);
        var tracePath = AotSession.GetTracePath(config, pidText);
        var hasSamples = File.Exists(samplePath);
        var hasTrace = File.Exists(tracePath);
        if (AotSession.WantsSamples(config) && !hasSamples)
            Console.Error.WriteLine($"Warning: No sampler output at {samplePath}; the sampler library was not loaded into the app.");
        if (!hasSamples && !hasTrace)
        {
            Console.Error.WriteLine("Error: Nothing to import. For runtime events publish the app with <EventSourceSupport>true</EventSourceSupport>.");
            return false;
        }

        var outputPath = NdjsonMerger.ComputeMergedPath(config.Output.Path, config.SessionId);
        try
        {
            var result = await AotSession.ImportAsync(hasSamples ? [samplePath] : null, hasTrace ? tracePath : null,
                exePath, config, outputPath, cancellationToken);
            Console.Error.WriteLine($"Imported {result.SampleCount} stack samples into {Path.GetFileName(outputPath)}");
            return true;
        }
        catch (InvalidDataException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message} Input kept at {(hasSamples ? samplePath : tracePath)}.");
            return false;
        }
    }
}
