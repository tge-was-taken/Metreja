using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Metreja.Tool.Config;

namespace Metreja.Tool.Import;

internal sealed record ImportResult(int SampleCount, int EventCount);

/// <summary>
/// Converts sampled stacks and EventPipe runtime events from a Native AOT process into Metreja NDJSON.
/// </summary>
/// <remarks>
/// Each thread's sampled stack (included frames only) is diffed against its previous sample: popped frames
/// get a leave, pushed frames an enter, both at the sample timestamp. Durations are therefore multiples of
/// the sampling interval and call counts are the number of observed entries, not exact calls.
/// </remarks>
internal sealed class TraceImporter
{
    private const string SampleProfilerProvider = "Microsoft-DotNETCore-SampleProfiler";
    private const string RuntimeProvider = "Microsoft-Windows-DotNETRuntime";
    private const string RundownProvider = "Microsoft-Windows-DotNETRuntimeRundown";
    private const double AllocationSamplingMeanBytes = 100 * 1024;

    private static readonly JsonSerializerOptions s_jsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly ProfilerConfig _config;
    private readonly HashSet<string> _events;
    private readonly NativeAotNames _names;
    private readonly List<(long TsNs, int Order, string Line)> _lines = [];
    private readonly Dictionary<ManagedMethod, MethodStats> _methodStats = [];
    private readonly Dictionary<(string ExType, ManagedMethod Method), long> _exceptionStats = [];
    private readonly Dictionary<string, bool> _filterCache = [];
    private int _pid;

    public int EventCount => _lines.Count;

    private sealed class MethodStats
    {
        public long CallCount;
        public long TotalSelfNs;
        public long MaxSelfNs;
        public long TotalInclusiveNs;
        public long MaxInclusiveNs;
    }

    private sealed record Frame(ulong Key, ManagedMethod Method);

    private sealed record StackSample(long TsNs, long Tid, Frame[] Frames);

    private sealed class OpenFrame(Frame frame, long enterTsNs)
    {
        public Frame Frame { get; } = frame;
        public long EnterTsNs { get; } = enterTsNs;
        public long ChildNs { get; set; }
    }

    public TraceImporter(ProfilerConfig config)
    {
        _config = config;
        _events = new HashSet<string>(config.Instrumentation.Events ?? [], StringComparer.OrdinalIgnoreCase);
        var assemblyRules = config.Instrumentation.Includes.Concat(config.Instrumentation.Excludes)
            .Where(r => r.Level == "assembly")
            .Select(r => r.Pattern);
        _names = new NativeAotNames(assemblyRules);
    }

    /// <summary>
    /// Imports an EventPipe trace, resolving stack addresses with the binary's symbols. With includeSamples false,
    /// SampleProfiler events are skipped because CPU samples come from the native sampler instead.
    /// </summary>
    public ImportResult ImportNettrace(NettraceTrace trace, ISymbolTable symbols, bool includeSamples = true)
    {
        _pid = trace.ProcessId;
        var moduleBase = FindModuleBase(trace);
        DebugLog.Write("import", $"events={trace.Events.Count} moduleBase=0x{moduleBase:x} symbols={symbols.FunctionCount}");
        var resolveStack = CreateStackResolver(symbols, moduleBase);

        var samples = new List<StackSample>();
        var gcStarts = new Stack<long>();
        var contentionStarts = new Dictionary<long, long>();
        // Native AOT runtime events carry no stacks, so allocations have no call site
        var allocations = new Dictionary<string, (double Count, long TsNs, long Tid)>(StringComparer.Ordinal);
        long? pendingGcDurationNs = null;
        long pendingGcEndTsNs = 0;

        foreach (var e in trace.Events.OrderBy(e => e.Timestamp))
        {
            var tsNs = trace.ToNanoseconds(e.Timestamp);
            var payload = e.Payload.AsSpan();

            if (e.Provider == SampleProfilerProvider)
            {
                if (includeSamples)
                    samples.Add(new StackSample(tsNs, e.ThreadId, resolveStack(e.Stack)));
                continue;
            }

            if (e.Provider != RuntimeProvider)
                continue;

            switch (e.EventId)
            {
                case 1 when payload.Length >= 12: // GCStart
                {
                    gcStarts.Push(tsNs);
                    if (!Wants("gc_start"))
                        break;
                    var depth = BitConverter.ToUInt32(payload[4..]);
                    var reason = BitConverter.ToUInt32(payload[8..]);
                    // Induced, InducedNotForced, InducedLowMemory
                    var reasonName = reason is 1 or 7 or 9 ? "induced" : "other";
                    AddLine(tsNs, w =>
                    {
                        w.WriteString("event", "gc_start");
                        WriteCommon(w, tsNs);
                        w.WriteBoolean("gen0", true);
                        w.WriteBoolean("gen1", depth >= 1);
                        w.WriteBoolean("gen2", depth >= 2);
                        w.WriteString("reason", reasonName);
                    });
                    break;
                }
                case 2: // GCEnd
                {
                    var startNs = gcStarts.Count > 0 ? gcStarts.Pop() : tsNs;
                    if (!Wants("gc_end"))
                        break;
                    FlushGcEnd(pendingGcDurationNs, pendingGcEndTsNs, null);
                    pendingGcDurationNs = tsNs - startNs;
                    pendingGcEndTsNs = tsNs;
                    break;
                }
                case 4 when payload.Length >= 92: // GCHeapStats
                {
                    var sizes = new ulong[10];
                    for (var i = 0; i < 8; i++)
                        sizes[i] = BitConverter.ToUInt64(payload[(i * 8)..]);
                    if (payload.Length >= 110)
                    {
                        sizes[8] = BitConverter.ToUInt64(payload[94..]);
                        sizes[9] = BitConverter.ToUInt64(payload[102..]);
                    }
                    var heapSize = sizes[0] + sizes[2] + sizes[4] + sizes[6] + sizes[8];
                    FlushGcEnd(pendingGcDurationNs, pendingGcEndTsNs, heapSize);
                    pendingGcDurationNs = null;

                    if (!Wants("gc_heap_stats"))
                        break;
                    var finalization = BitConverter.ToUInt64(payload[72..]);
                    var pinned = BitConverter.ToUInt32(payload[80..]);
                    AddLine(tsNs, w =>
                    {
                        w.WriteString("event", "gc_heap_stats");
                        WriteCommon(w, tsNs);
                        string[] names = ["gen0", "gen1", "gen2", "loh", "poh"];
                        for (var i = 0; i < names.Length; i++)
                        {
                            w.WriteNumber(names[i] + "SizeBytes", sizes[i * 2]);
                            w.WriteNumber(names[i] + "PromotedBytes", sizes[(i * 2) + 1]);
                        }
                        w.WriteNumber("finalizationQueueLength", finalization);
                        w.WriteNumber("pinnedObjectCount", pinned);
                    });
                    break;
                }
                case 303 when Wants("alloc_by_class"): // AllocationSampled
                {
                    // AllocationKind u32, ClrInstanceID u16, TypeID ptr, TypeName string, Address ptr, ObjectSize u64, SampledByteOffset u64
                    var offset = 6;
                    var typeId = trace.PointerSize == 8 ? PayloadReader.ReadUInt64(payload, ref offset) : PayloadReader.ReadUInt32(payload, ref offset);
                    var typeName = PayloadReader.ReadUtf16String(payload, ref offset);
                    offset += trace.PointerSize;
                    var objectSize = PayloadReader.ReadUInt64(payload, ref offset);

                    // NativeAOT reports TypeName "NULL"; the TypeID is the MethodTable address
                    if (string.IsNullOrEmpty(typeName) || typeName == "NULL")
                    {
                        var mangled = symbols.FindMethodTable(typeId - moduleBase);
                        typeName = mangled is null ? $"0x{typeId - moduleBase:x}" : _names.FormatTypeName(mangled);
                    }

                    // Sampling is Poisson with a 100 KB mean, so one sample of size s stands for 1/(1-e^(-s/mean)) objects
                    var weight = 1.0 / (1.0 - Math.Exp(-(double)Math.Max(objectSize, 1UL) / AllocationSamplingMeanBytes));
                    var existing = allocations.GetValueOrDefault(typeName);
                    allocations[typeName] = (existing.Count + weight, tsNs, e.ThreadId);
                    break;
                }
                case 80 when Wants("exception") || Wants("exception_stats"): // ExceptionThrown
                {
                    var offset = 0;
                    var exType = PayloadReader.ReadUtf16String(payload, ref offset);
                    var stack = resolveStack(e.Stack);
                    if (stack.Length == 0)
                        break;
                    var method = stack[^1].Method;
                    _exceptionStats[(exType, method)] = _exceptionStats.GetValueOrDefault((exType, method)) + 1;
                    if (!Wants("exception"))
                        break;
                    var tid = e.ThreadId;
                    AddLine(tsNs, w =>
                    {
                        w.WriteString("event", "exception");
                        WriteCommon(w, tsNs);
                        w.WriteNumber("tid", tid);
                        WriteMethod(w, method);
                        w.WriteString("exType", exType);
                    });
                    break;
                }
                case 81: // ContentionStart
                {
                    contentionStarts[e.ThreadId] = tsNs;
                    if (!Wants("contention_start"))
                        break;
                    var tid = e.ThreadId;
                    AddLine(tsNs, w =>
                    {
                        w.WriteString("event", "contention_start");
                        WriteCommon(w, tsNs);
                        w.WriteNumber("tid", tid);
                    });
                    break;
                }
                case 91 when Wants("contention_end"): // ContentionStop
                {
                    var tid = e.ThreadId;
                    var durationNs = contentionStarts.Remove(tid, out var start) ? tsNs - start : 0;
                    AddLine(tsNs, w =>
                    {
                        w.WriteString("event", "contention_end");
                        WriteCommon(w, tsNs);
                        w.WriteNumber("tid", tid);
                        w.WriteNumber("durationNs", durationNs);
                    });
                    break;
                }
            }
        }

        FlushGcEnd(pendingGcDurationNs, pendingGcEndTsNs, null);

        // Sorted after all leave events so analyzers don't charge them to whatever method was running
        foreach (var (className, (count, tsNs, tid)) in allocations)
        {
            var rounded = Math.Max(1L, (long)Math.Round(count));
            AddLine(long.MaxValue, w =>
            {
                w.WriteString("event", "alloc_by_class");
                WriteCommon(w, tsNs);
                w.WriteNumber("tid", tid);
                w.WriteString("className", className);
                w.WriteNumber("count", rounded);
            });
        }

        AddSamples(samples, trace.SampleIntervalNs);
        return new ImportResult(samples.Count, _lines.Count);
    }

    /// <summary>
    /// Imports stacks from the native sampler (METREJA_SAMPLER_OUTPUT).
    /// </summary>
    public ImportResult ImportSamples(IEnumerable<SampleFile> files, ISymbolTable symbols)
    {
        var count = 0;
        foreach (var file in files)
        {
            if (_pid == 0)
                _pid = file.ProcessId;
            DebugLog.Write("import", $"samples={file.Samples.Count} moduleBase=0x{file.ModuleBase:x} symbols={symbols.FunctionCount}");
            var resolveStack = CreateStackResolver(symbols, file.ModuleBase);
            var samples = file.Samples.Select(s => new StackSample(s.TsNs, s.Tid, resolveStack(s.Addresses))).ToList();
            // One process per file: closing its threads here keeps the gap to the next file's run out of the timings
            AddSamples(samples, file.IntervalNs);
            count += samples.Count;
        }
        return new ImportResult(count, _lines.Count);
    }

    /// <summary>
    /// Imports `perf script -F tid,time,ip,sym` output. Only CPU samples; perf has no GC or allocation events.
    /// </summary>
    public ImportResult ImportPerfScript(IEnumerable<string> lines, long sampleIntervalNs)
    {
        var samples = new List<StackSample>();
        var symbolKeys = new Dictionary<string, ulong>(StringComparer.Ordinal);
        var parsed = new Dictionary<string, ManagedMethod?>(StringComparer.Ordinal);
        long tid = 0, tsNs = 0;
        var frames = new List<Frame>();
        var inSample = false;

        void EndSample()
        {
            if (inSample)
            {
                frames.Reverse();
                samples.Add(new StackSample(tsNs, tid, [.. frames]));
            }
            frames.Clear();
            inSample = false;
        }

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0)
            {
                EndSample();
                continue;
            }

            // Frames are tab-indented; anything else starts a sample
            if (raw[0] != '\t')
            {
                // Header: "<comm> <tid> <seconds>.<fraction>:" or "<tid> <seconds>.<fraction>:" depending on -F
                EndSample();
                var colon = line.IndexOf(':');
                var fields = (colon < 0 ? line : line[..colon]).Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2 || !decimal.TryParse(fields[^1], System.Globalization.CultureInfo.InvariantCulture, out var seconds)
                    || !long.TryParse(fields[^2].Split('/')[^1], out tid))
                {
                    continue;
                }
                tsNs = (long)(seconds * 1_000_000_000m);
                inSample = true;
                continue;
            }

            // Frame: "<hex ip> <symbol>[+0xoff] (<dso>)"
            var space = line.IndexOf(' ');
            if (space < 0)
                continue;
            var symbol = line[(space + 1)..];
            var dso = symbol.LastIndexOf(" (", StringComparison.Ordinal);
            if (dso >= 0)
                symbol = symbol[..dso];
            var plus = symbol.LastIndexOf("+0x", StringComparison.Ordinal);
            if (plus > 0)
                symbol = symbol[..plus];

            if (!parsed.TryGetValue(symbol, out var method))
            {
                method = _names.ParseMethod(symbol) is { } m && IsIncluded(m) ? m : null;
                parsed[symbol] = method;
            }
            if (method is { } included)
            {
                if (!symbolKeys.TryGetValue(symbol, out var key))
                    symbolKeys[symbol] = key = (ulong)symbolKeys.Count + 1;
                frames.Add(new Frame(key, included));
            }
        }
        EndSample();

        AddSamples(samples, sampleIntervalNs);
        return new ImportResult(samples.Count, _lines.Count);
    }

    /// <summary>
    /// Returns a function that maps an innermost-first address stack to the included frames, outermost first.
    /// </summary>
    private Func<ulong[], Frame[]> CreateStackResolver(ISymbolTable symbols, ulong moduleBase)
    {
        var frameCache = new Dictionary<ulong, Frame?>();
        Frame? ResolveFrame(ulong ip)
        {
            if (frameCache.TryGetValue(ip, out var cached))
                return cached;
            Frame? frame = null;
            var function = symbols.FindFunction(ip - moduleBase);
            if (function is { } f && _names.ParseMethod(f.Name) is { } method && IsIncluded(method))
                frame = new Frame(f.Start, method);
            frameCache[ip] = frame;
            return frame;
        }

        return ips =>
        {
            // Caller frames hold return addresses, so look up ip - 1 to stay inside the calling function
            var frames = new List<Frame>(ips.Length);
            for (var i = ips.Length - 1; i >= 0; i--)
            {
                if (ips[i] > moduleBase && ResolveFrame(i == 0 ? ips[i] : ips[i] - 1) is { } frame)
                    frames.Add(frame);
            }
            return [.. frames];
        };
    }

    /// <summary>
    /// Writes the session_metadata line and all converted events sorted by timestamp.
    /// </summary>
    public async Task WriteAsync(string outputPath, CancellationToken cancellationToken)
    {
        AddStatsLines();
        var startNs = _lines.Count > 0 ? _lines.Min(l => l.TsNs) : 0;
        var metadata = BuildLine(w =>
        {
            w.WriteString("event", "session_metadata");
            WriteCommon(w, startNs);
            w.WriteString("scenario", _config.Metadata.Scenario);
            w.WriteBoolean("sampled", true);
        });

        var ordered = _lines.OrderBy(l => l.TsNs).ThenBy(l => l.Order).Select(l => l.Line);
        var directory = Path.GetDirectoryName(Path.GetFullPath(outputPath));
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        await File.WriteAllLinesAsync(outputPath, ordered.Prepend(metadata), cancellationToken);
    }

    private void AddSamples(List<StackSample> samples, long intervalNs)
    {
        var emitCalls = Wants("enter") || Wants("leave");
        foreach (var thread in samples.GroupBy(s => s.Tid))
        {
            var open = new List<OpenFrame>();
            var lastTsNs = 0L;
            foreach (var sample in thread.OrderBy(s => s.TsNs))
            {
                var common = 0;
                while (common < open.Count && common < sample.Frames.Length && open[common].Frame.Key == sample.Frames[common].Key)
                    common++;
                CloseFrames(open, common, sample.TsNs, thread.Key, emitCalls);
                for (var depth = common; depth < sample.Frames.Length; depth++)
                {
                    var frame = sample.Frames[depth];
                    open.Add(new OpenFrame(frame, sample.TsNs));
                    if (Wants("enter"))
                        AddCallLine("enter", sample.TsNs, thread.Key, depth, frame.Method, null);
                }
                lastTsNs = sample.TsNs;
            }
            CloseFrames(open, 0, lastTsNs + intervalNs, thread.Key, emitCalls);
        }
    }

    private void AddStatsLines()
    {
        if (Wants("method_stats"))
        {
            foreach (var (method, stats) in _methodStats)
            {
                AddLine(long.MaxValue, w =>
                {
                    w.WriteString("event", "method_stats");
                    WriteCommon(w, 0);
                    WriteMethod(w, method);
                    w.WriteNumber("callCount", stats.CallCount);
                    w.WriteNumber("totalSelfNs", stats.TotalSelfNs);
                    w.WriteNumber("maxSelfNs", stats.MaxSelfNs);
                    w.WriteNumber("totalInclusiveNs", stats.TotalInclusiveNs);
                    w.WriteNumber("maxInclusiveNs", stats.MaxInclusiveNs);
                });
            }
        }
        if (Wants("exception_stats"))
        {
            foreach (var ((exType, method), count) in _exceptionStats)
            {
                AddLine(long.MaxValue, w =>
                {
                    w.WriteString("event", "exception_stats");
                    WriteCommon(w, 0);
                    w.WriteString("exType", exType);
                    WriteMethod(w, method);
                    w.WriteNumber("count", count);
                });
            }
        }
    }

    private void CloseFrames(List<OpenFrame> open, int keep, long tsNs, long tid, bool emitCalls)
    {
        for (var depth = open.Count - 1; depth >= keep; depth--)
        {
            var frame = open[depth];
            var inclusiveNs = tsNs - frame.EnterTsNs;
            var selfNs = inclusiveNs - frame.ChildNs;
            if (depth > 0)
                open[depth - 1].ChildNs += inclusiveNs;
            open.RemoveAt(depth);

            var stats = _methodStats.TryGetValue(frame.Frame.Method, out var s) ? s : _methodStats[frame.Frame.Method] = new MethodStats();
            stats.CallCount++;
            stats.TotalSelfNs += selfNs;
            stats.MaxSelfNs = Math.Max(stats.MaxSelfNs, selfNs);
            stats.TotalInclusiveNs += inclusiveNs;
            stats.MaxInclusiveNs = Math.Max(stats.MaxInclusiveNs, inclusiveNs);

            if (emitCalls && Wants("leave"))
                AddCallLine("leave", tsNs, tid, depth, frame.Frame.Method, inclusiveNs);
        }
    }

    private void AddCallLine(string eventName, long tsNs, long tid, int depth, ManagedMethod method, long? deltaNs)
    {
        AddLine(tsNs, w =>
        {
            w.WriteString("event", eventName);
            WriteCommon(w, tsNs);
            w.WriteNumber("tid", tid);
            w.WriteNumber("depth", depth);
            WriteMethod(w, method);
            if (deltaNs is { } delta)
                w.WriteNumber("deltaNs", delta);
        });
    }

    // gc_end is held until the following GCHeapStats so it can carry the heap size
    private void FlushGcEnd(long? durationNs, long tsNs, ulong? heapSizeBytes)
    {
        if (durationNs is not { } duration)
            return;
        AddLine(tsNs, w =>
        {
            w.WriteString("event", "gc_end");
            WriteCommon(w, tsNs);
            w.WriteNumber("durationNs", duration);
            if (heapSizeBytes is { } heap)
                w.WriteNumber("heapSizeBytes", heap);
        });
    }

    private bool Wants(string eventName) => _events.Contains(eventName);

    private bool IsIncluded(ManagedMethod method)
    {
        var key = $"{method.Asm}|{method.Ns}|{method.Cls}|{method.M}";
        if (_filterCache.TryGetValue(key, out var cached))
            return cached;

        var instrumentation = _config.Instrumentation;
        var included = instrumentation.Includes.Count == 0 || instrumentation.Includes.Any(r => MatchesRule(r, method));
        included = included && !instrumentation.Excludes.Any(r => MatchesRule(r, method));
        _filterCache[key] = included;
        return included;
    }

    // Same semantics as the native profiler's ConfigReader::SimpleGlobMatch
    private static bool MatchesRule(FilterRule rule, ManagedMethod method)
    {
        var value = rule.Level switch
        {
            "assembly" => method.Asm,
            "namespace" => method.Ns,
            "class" => method.Cls,
            "method" => method.M,
            _ => null,
        };
        if (value is null)
            return false;

        var pattern = rule.Pattern;
        if (pattern == "*")
            return true;
        if (pattern.Length >= 2 && pattern[^1] == '*')
            return value.StartsWith(pattern[..^1], StringComparison.Ordinal);
        if (pattern.Length >= 2 && pattern[0] == '*' && pattern[1] == '.')
            return value.EndsWith(pattern[1..], StringComparison.Ordinal);
        return pattern == value;
    }

    private static ulong FindModuleBase(NettraceTrace trace)
    {
        // ModuleLoad (152), ModuleDCStart (153) and ModuleDCStop (154): in Native AOT the ModuleID is the image load address
        foreach (var e in trace.Events)
        {
            if (e.Provider is RuntimeProvider or RundownProvider && e.EventId is 152 or 153 or 154 && e.Payload.Length >= 8)
                return BitConverter.ToUInt64(e.Payload);
        }
        throw new InvalidDataException("The trace has no module events, so stack addresses cannot be resolved. Was the process stopped before the trace was closed?");
    }

    private void AddLine(long tsNs, Action<Utf8JsonWriter> write) => _lines.Add((tsNs, _lines.Count, BuildLine(write)));

    private static string BuildLine(Action<Utf8JsonWriter> write)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Encoder = s_jsonOptions.Encoder }))
        {
            writer.WriteStartObject();
            write(writer);
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.GetBuffer(), 0, (int)stream.Length);
    }

    private void WriteCommon(Utf8JsonWriter w, long tsNs)
    {
        w.WriteNumber("tsNs", tsNs);
        w.WriteNumber("pid", _pid);
        w.WriteString("sessionId", _config.SessionId);
    }

    private static void WriteMethod(Utf8JsonWriter w, ManagedMethod method)
    {
        w.WriteString("asm", method.Asm);
        w.WriteString("ns", method.Ns);
        w.WriteString("cls", method.Cls);
        w.WriteString("m", method.M);
    }
}
