using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Metreja.Tool.Import;

/// <summary>
/// Samples the stacks of an x64 Windows process from outside it. Once per interval each thread that used at least half
/// an interval of CPU is suspended, its stack walked with the unwind data (.pdata) of the loaded modules, and resumed.
/// Writes the same file as the native sampler on Linux and macOS.
/// </summary>
/// <remarks>
/// An in-process sampler thread can be killed by ExitProcess while it holds the exiting thread suspended, which
/// hangs the process; a sampler in another process does not have that problem and needs no library injection.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed class WindowsSampler
{
    private const int MaxFrames = 256;
    private const long ThreadRefreshNs = 10_000_000;
    private const long ModuleRefreshNs = 100_000_000;
    private const int StackChunkBytes = 16 * 1024;
    private const int MaxStackBytes = 1024 * 1024;
    private const byte RegisterRbp = 5;

    private const uint ProcessAccess = 0x0400 | 0x0010 | 0x00100000; // QUERY_INFORMATION | VM_READ | SYNCHRONIZE
    private const uint ThreadAccess = 0x0002 | 0x0008 | 0x0040; // SUSPEND_RESUME | GET_CONTEXT | QUERY_INFORMATION
    private const uint ContextControlInteger = 0x100003; // CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER
    private const int ContextSize = 0x4D0;
    private const int ContextFlagsOffset = 0x30;
    private const int ContextRspOffset = 0x98;
    private const int ContextRbpOffset = 0xA0;
    private const int ContextRipOffset = 0xF8;
    private const uint WaitObject0 = 0;
    private const uint ListModulesAll = 3;

    private readonly IntPtr _process;
    private readonly int _processId;
    private readonly string _exePath;
    private readonly uint _intervalUs;
    private readonly string _outputPath;
    private readonly Thread _thread;
    private readonly Dictionary<uint, SampledThread> _threads = [];
    private readonly ulong[] _frames = new ulong[MaxFrames];
    private readonly byte[] _stack = new byte[MaxStackBytes];
    private readonly StringBuilder _line = new();
    private List<Module> _modules = [];
    private long _lastModuleRefresh;
    private long _cycleThreshold;
    private ulong _stackStart;
    private ulong _stackEnd;
    private int _stackLoaded;

    private sealed class SampledThread(IntPtr handle, uint id, ulong stackBase)
    {
        public IntPtr Handle { get; } = handle;
        public uint Id { get; } = id;
        public ulong StackBase { get; } = stackBase;
        public ulong LastCycles { get; set; }
    }

    private sealed class Module(ulong start, ulong end)
    {
        public ulong Start { get; } = start;
        public ulong End { get; } = end;
        // Sorted RUNTIME_FUNCTION entries as (begin RVA, end RVA, unwind info RVA); null until first used
        public uint[]? Functions { get; set; }
        public Dictionary<uint, byte[]?> UnwindInfo { get; } = [];
    }

    private WindowsSampler(IntPtr process, int processId, string exePath, string outputPath, uint intervalUs)
    {
        _process = process;
        _processId = processId;
        _exePath = exePath;
        _intervalUs = intervalUs;
        _outputPath = outputPath;
        _thread = new Thread(Run) { IsBackground = true, Name = "Metreja sampler", Priority = ThreadPriority.AboveNormal };
    }

    /// <summary>
    /// Starts sampling the process until it exits. Call before the process's first thread is resumed to see its startup.
    /// </summary>
    public static WindowsSampler Start(int processId, string exePath, string outputPath, uint intervalUs)
    {
        if (RuntimeInformation.OSArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("Native AOT sampling on Windows supports x64 only.");

        var process = OpenProcess(ProcessAccess, false, processId);
        if (process == IntPtr.Zero)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        var sampler = new WindowsSampler(process, processId, exePath, outputPath, intervalUs);
        sampler._thread.Start();
        return sampler;
    }

    /// <summary>
    /// Waits until the process has exited and all samples are written.
    /// </summary>
    public void WaitForExit() => _thread.Join();

    private void Run()
    {
        using var writer = new StreamWriter(_outputPath, append: false, new UTF8Encoding(false), 64 * 1024);
        var timer = CreateWaitableTimerExW(IntPtr.Zero, null, 0x2 /* HIGH_RESOLUTION */, 0x1F0003);
        try
        {
            _cycleThreshold = MeasureCyclesPerMicrosecond() * _intervalUs / 2;
            WriteHeader(writer);
            var handles = new[] { _process, timer };
            var lastThreadRefresh = GetTimestampNs() - ThreadRefreshNs;
            var intervalNs = _intervalUs * 1000L;
            var nextTick = GetTimestampNs();
            while (true)
            {
                // Ticks at fixed times, so timer latency does not stretch the interval
                var now = GetTimestampNs();
                nextTick = Math.Max(nextTick + intervalNs, now);
                var dueTime = -Math.Max(1, (nextTick - now) / 100);
                if (timer == IntPtr.Zero || !SetWaitableTimer(timer, ref dueTime, 0, IntPtr.Zero, IntPtr.Zero, false))
                {
                    if (WaitForSingleObject(_process, Math.Max(1, _intervalUs / 1000)) == WaitObject0)
                        break;
                }
                else if (WaitForMultipleObjects(2, handles, false, uint.MaxValue) == WaitObject0)
                {
                    break;
                }

                now = GetTimestampNs();
                if (now - lastThreadRefresh >= ThreadRefreshNs)
                {
                    RefreshThreads();
                    lastThreadRefresh = now;
                }
                SampleThreads(writer);
            }
        }
        finally
        {
            if (timer != IntPtr.Zero)
                CloseHandle(timer);
            foreach (var thread in _threads.Values)
                CloseHandle(thread.Handle);
            CloseHandle(_process);
        }
    }

    private void WriteHeader(StreamWriter writer)
    {
        writer.Write($"metreja-samples 1\npid {_processId}\ninterval-us {_intervalUs}\n");
        writer.Write(string.Create(CultureInfo.InvariantCulture, $"module {GetImageBase():x} {_exePath}\n"));
    }

    private void SampleThreads(StreamWriter writer)
    {
        var context = Marshal.AllocHGlobal(ContextSize + 16);
        try
        {
            // CONTEXT must be 16-byte aligned
            var aligned = context + (int)(-(long)context & 15);
            foreach (var thread in _threads.Values)
            {
                if (!QueryThreadCycleTime(thread.Handle, out var cycles))
                    continue;
                var used = cycles - thread.LastCycles;
                thread.LastCycles = cycles;
                if (used < (ulong)_cycleThreshold)
                    continue;

                var timestamp = GetTimestampNs();
                var count = CaptureStack(thread, aligned);
                if (count > 0)
                    WriteSample(writer, thread.Id, timestamp, count);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(context);
        }
    }

    private int CaptureStack(SampledThread thread, IntPtr context)
    {
        if (SuspendThread(thread.Handle) == uint.MaxValue)
            return 0;
        try
        {
            Marshal.WriteInt32(context, ContextFlagsOffset, unchecked((int)ContextControlInteger));
            if (!GetThreadContext(thread.Handle, context))
                return 0;
            var rip = (ulong)Marshal.ReadInt64(context, ContextRipOffset);
            var rsp = (ulong)Marshal.ReadInt64(context, ContextRspOffset);
            var rbp = (ulong)Marshal.ReadInt64(context, ContextRbpOffset);
            _stackStart = rsp;
            _stackEnd = thread.StackBase > rsp ? Math.Min(thread.StackBase, rsp + MaxStackBytes) : rsp + MaxStackBytes;
            _stackLoaded = 0;
            return Walk(rip, rsp, rbp);
        }
        finally
        {
            _ = ResumeThread(thread.Handle);
        }
    }

    private void WriteSample(StreamWriter writer, uint tid, long timestamp, int count)
    {
        _line.Clear();
        _line.Append(CultureInfo.InvariantCulture, $"s {tid} {timestamp}");
        for (var i = 0; i < count; i++)
            _line.Append(' ').Append(_frames[i].ToString("x", CultureInfo.InvariantCulture));
        writer.Write(_line.Append('\n'));
    }

    // x64 unwinding as RtlVirtualUnwind does it, tracking only RIP, RSP and RBP (the frame register Native AOT and
    // MSVC use). The stack is read from the suspended thread; code and unwind data from the mapped images.
    private int Walk(ulong rip, ulong rsp, ulong rbp)
    {
        var count = 0;
        while (count < MaxFrames && rip != 0)
        {
            _frames[count++] = rip;
            var firstFrame = count == 1;
            // A return address may follow a call at the very end of a function
            var lookup = firstFrame ? rip : rip - 1;
            var previousRsp = rsp;
            bool unwound;
            if (FindModule(lookup) is { } module && FindFunction(module, lookup) is { } function)
                unwound = Unwind(module, function, lookup, firstFrame, ref rip, ref rsp, ref rbp);
            else if (firstFrame)
                unwound = PopReturnAddress(ref rip, ref rsp); // leaf function without unwind data
            else
                break;
            if (!unwound || rsp <= previousRsp)
                break;
        }
        return count;
    }

    private bool PopReturnAddress(ref ulong rip, ref ulong rsp)
    {
        if (!ReadStack(rsp, out rip))
            return false;
        rsp += 8;
        return true;
    }

    private bool Unwind(Module module, (uint Begin, uint UnwindRva) function, ulong pc, bool firstFrame,
        ref ulong rip, ref ulong rsp, ref ulong rbp)
    {
        if (firstFrame && TryUnwindEpilog(pc, ref rip, ref rsp, ref rbp))
            return true;

        var prologOffset = (uint)(pc - module.Start) - function.Begin;
        var unwindRva = function.UnwindRva;
        for (var chain = 0; chain < 32; chain++)
        {
            if (GetUnwindInfo(module, unwindRva) is not { } info)
                return false;
            var flags = info[0] >> 3;
            var codeCount = info[2];
            var frameRegister = info[3] & 0xF;
            var frameOffset = (ulong)(info[3] >> 4) * 16;

            var frameBase = rsp;
            if (frameRegister != 0 && UsesFrameRegister(info, prologOffset))
            {
                if (frameRegister != RegisterRbp)
                    return false;
                frameBase = rbp - frameOffset;
            }

            for (var i = 0; i < codeCount;)
            {
                var codeOffset = info[4 + (i * 2)];
                var op = info[5 + (i * 2)] & 0xF;
                var opInfo = info[5 + (i * 2)] >> 4;
                var slots = GetSlotCount(op, opInfo);
                if (codeOffset <= prologOffset)
                {
                    if (!ApplyUnwindCode(info, i, op, opInfo, frameBase, ref rip, ref rsp, ref rbp, out var machineFrame))
                        return false;
                    if (machineFrame)
                        return true;
                }
                i += slots;
            }

            if ((flags & 0x4) == 0) // UNW_FLAG_CHAININFO
                break;
            var chained = 4 + (((codeCount + 1) & ~1) * 2);
            unwindRva = BinaryPrimitives.ReadUInt32LittleEndian(info.AsSpan(chained + 8));
            // The codes of the parent entry all ran before the chained part
            prologOffset = uint.MaxValue;
        }
        return PopReturnAddress(ref rip, ref rsp);
    }

    private static bool UsesFrameRegister(byte[] info, uint prologOffset)
    {
        if (prologOffset >= info[1] || ((info[0] >> 3) & 0x4) != 0)
            return true;
        for (var i = 0; i < info[2]; i += GetSlotCount(info[5 + (i * 2)] & 0xF, info[5 + (i * 2)] >> 4))
        {
            if ((info[5 + (i * 2)] & 0xF) == 3 && info[4 + (i * 2)] <= prologOffset)
                return true;
        }
        return false;
    }

    private static int GetSlotCount(int op, int opInfo) => op switch
    {
        1 => opInfo == 0 ? 2 : 3, // ALLOC_LARGE
        4 or 6 or 8 => 2, // SAVE_NONVOL, EPILOG, SAVE_XMM128
        5 or 7 or 9 => 3, // SAVE_NONVOL_FAR, SPARE, SAVE_XMM128_FAR
        _ => 1,
    };

    private bool ApplyUnwindCode(byte[] info, int index, int op, int opInfo, ulong frameBase,
        ref ulong rip, ref ulong rsp, ref ulong rbp, out bool machineFrame)
    {
        machineFrame = false;
        var next = info.AsSpan(4 + ((index + 1) * 2));
        switch (op)
        {
            case 0: // PUSH_NONVOL
                if (opInfo == RegisterRbp && !ReadStack(rsp, out rbp))
                    return false;
                rsp += 8;
                return true;
            case 1: // ALLOC_LARGE
                rsp += opInfo == 0 ? BinaryPrimitives.ReadUInt16LittleEndian(next) * 8u : BinaryPrimitives.ReadUInt32LittleEndian(next);
                return true;
            case 2: // ALLOC_SMALL
                rsp += ((ulong)opInfo * 8) + 8;
                return true;
            case 3: // SET_FPREG
                rsp = frameBase;
                return true;
            case 4: // SAVE_NONVOL
                return opInfo != RegisterRbp || ReadStack(frameBase + (BinaryPrimitives.ReadUInt16LittleEndian(next) * 8u), out rbp);
            case 5: // SAVE_NONVOL_FAR
                return opInfo != RegisterRbp || ReadStack(frameBase + BinaryPrimitives.ReadUInt32LittleEndian(next), out rbp);
            case 10: // PUSH_MACHFRAME: the CPU pushed SS, RSP, EFLAGS, CS, RIP and maybe an error code
                if (opInfo == 1)
                    rsp += 8;
                machineFrame = true;
                return ReadStack(rsp, out rip) && ReadStack(rsp + 24, out rsp);
            default: // EPILOG and XMM saves do not change RIP, RSP or RBP
                return true;
        }
    }

    // An epilog is an optional RSP adjustment, register pops and a return or tail jump; unwind codes describe the
    // prolog only, so a thread stopped in an epilog is unwound by running the rest of it.
    private bool TryUnwindEpilog(ulong pc, ref ulong rip, ref ulong rsp, ref ulong rbp)
    {
        Span<byte> code = stackalloc byte[64];
        if (!ReadProcessMemory(_process, pc, ref MemoryMarshal.GetReference(code), (nuint)code.Length, out var read) || read < 16)
            return false;

        var sp = rsp;
        var bp = rbp;
        var i = 0;
        if (code[0] == 0x48 && code[1] == 0x83 && code[2] == 0xC4)
            (sp, i) = (sp + (ulong)(long)(sbyte)code[3], 4); // add rsp, imm8
        else if (code[0] == 0x48 && code[1] == 0x81 && code[2] == 0xC4)
            (sp, i) = (sp + (ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(code[3..]), 7); // add rsp, imm32
        else if (code[0] == 0x48 && code[1] == 0x8D && code[2] == 0x65)
            (sp, i) = (bp + (ulong)(long)(sbyte)code[3], 4); // lea rsp, [rbp+disp8]
        else if (code[0] == 0x48 && code[1] == 0x8D && code[2] == 0xA5)
            (sp, i) = (bp + (ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(code[3..]), 7); // lea rsp, [rbp+disp32]

        while (i < (int)read - 2)
        {
            if (code[i] is >= 0x58 and <= 0x5F) // pop r64
            {
                if (code[i] == 0x58 + RegisterRbp && !ReadStack(sp, out bp))
                    return false;
                sp += 8;
                i++;
            }
            else if (code[i] == 0x41 && code[i + 1] is >= 0x58 and <= 0x5F) // pop r8-r15
            {
                sp += 8;
                i += 2;
            }
            else
            {
                break;
            }
        }

        var isReturn = code[i] is 0xC3 or 0xC2 || (code[i] == 0xF3 && code[i + 1] == 0xC3);
        // A jmp ends an epilog only after an adjustment or a pop; on its own it is an ordinary branch
        var isTailJump = i > 0 && (code[i] == 0xE9 || (code[i] == 0xFF && code[i + 1] == 0x25) || (code[i] == 0x48 && code[i + 1] == 0xFF));
        if (!isReturn && !isTailJump)
            return false;
        if (!ReadStack(sp, out var returnAddress))
            return false;
        (rip, rsp, rbp) = (returnAddress, sp + 8, bp);
        return true;
    }

    // Reads a word of the sampled thread's stack, copying it in chunks on first access
    private bool ReadStack(ulong address, out ulong value)
    {
        value = 0;
        if (address < _stackStart || address + 8 > _stackEnd)
            return false;
        var offset = (int)(address - _stackStart);
        while (offset + 8 > _stackLoaded)
        {
            var length = (int)Math.Min((ulong)StackChunkBytes, _stackEnd - (_stackStart + (ulong)_stackLoaded));
            if (length <= 0
                || !ReadProcessMemory(_process, _stackStart + (ulong)_stackLoaded, ref _stack[_stackLoaded], (nuint)length, out var read)
                || read == 0)
            {
                // Past the committed part of the stack
                _stackEnd = _stackStart + (ulong)_stackLoaded;
                return false;
            }
            _stackLoaded += (int)read;
        }
        value = BinaryPrimitives.ReadUInt64LittleEndian(_stack.AsSpan(offset));
        return true;
    }

    private Module? FindModule(ulong address)
    {
        if (BinarySearchModule(address) is { } module)
            return module;
        var now = GetTimestampNs();
        if (_lastModuleRefresh != 0 && now - _lastModuleRefresh < ModuleRefreshNs)
            return null;
        _lastModuleRefresh = now;
        RefreshModules();
        return BinarySearchModule(address);
    }

    private Module? BinarySearchModule(ulong address)
    {
        int low = 0, high = _modules.Count - 1;
        while (low <= high)
        {
            var mid = (low + high) / 2;
            var module = _modules[mid];
            if (address < module.Start)
                high = mid - 1;
            else if (address >= module.End)
                low = mid + 1;
            else
                return module;
        }
        return null;
    }

    private void RefreshModules()
    {
        var handles = new IntPtr[1024];
        if (!K32EnumProcessModulesEx(_process, handles, handles.Length * IntPtr.Size, out var needed, ListModulesAll))
            return;
        var known = _modules.ToDictionary(m => m.Start);
        var modules = new List<Module>();
        for (var i = 0; i < Math.Min(needed / IntPtr.Size, handles.Length); i++)
        {
            if (!K32GetModuleInformation(_process, handles[i], out var moduleInfo, Marshal.SizeOf<ModuleInfo>()))
                continue;
            var start = (ulong)(long)moduleInfo.BaseOfDll;
            modules.Add(known.TryGetValue(start, out var existing) ? existing : new Module(start, start + moduleInfo.SizeOfImage));
        }
        modules.Sort((a, b) => a.Start.CompareTo(b.Start));
        _modules = modules;
    }

    private (uint Begin, uint UnwindRva)? FindFunction(Module module, ulong address)
    {
        module.Functions ??= ReadFunctionTable(module.Start);
        var functions = module.Functions;
        var rva = (uint)(address - module.Start);
        int low = 0, high = (functions.Length / 3) - 1;
        while (low <= high)
        {
            var mid = (low + high) / 2;
            if (rva < functions[mid * 3])
                high = mid - 1;
            else if (rva >= functions[(mid * 3) + 1])
                low = mid + 1;
            else
                return (functions[mid * 3], functions[(mid * 3) + 2]);
        }
        return null;
    }

    // The exception directory of a mapped PE32+ image: an array of RUNTIME_FUNCTION sorted by begin address
    private uint[] ReadFunctionTable(ulong imageBase)
    {
        var headers = ReadRemote(imageBase, 0x400);
        if (headers is null)
            return [];
        var ntHeaders = BinaryPrimitives.ReadInt32LittleEndian(headers.AsSpan(0x3C));
        if (ntHeaders < 0 || ntHeaders + 168 > headers.Length || BinaryPrimitives.ReadUInt16LittleEndian(headers.AsSpan(ntHeaders + 24)) != 0x20B)
            return [];
        var directory = ntHeaders + 24 + 112 + (3 * 8);
        var rva = BinaryPrimitives.ReadUInt32LittleEndian(headers.AsSpan(directory));
        var size = BinaryPrimitives.ReadInt32LittleEndian(headers.AsSpan(directory + 4));
        if (rva == 0 || size <= 0 || ReadRemote(imageBase + rva, size - (size % 12)) is not { } table)
            return [];
        return MemoryMarshal.Cast<byte, uint>(table).ToArray();
    }

    private byte[]? GetUnwindInfo(Module module, uint rva)
    {
        if (module.UnwindInfo.TryGetValue(rva, out var cached))
            return cached;
        var header = ReadRemote(module.Start + rva, 4);
        // Header, codes padded to an even count, then a chained RUNTIME_FUNCTION if any
        var info = header is null ? null : ReadRemote(module.Start + rva, 4 + (((header[2] + 1) & ~1) * 2) + 12);
        module.UnwindInfo[rva] = info;
        return info;
    }

    private byte[]? ReadRemote(ulong address, int length)
    {
        var buffer = new byte[length];
        return ReadProcessMemory(_process, address, ref buffer[0], (nuint)length, out var read) && read == (nuint)length
            ? buffer
            : null;
    }

    private void RefreshThreads()
    {
        var seen = new HashSet<uint>();
        var opened = new List<IntPtr>();
        var current = IntPtr.Zero;
        while (NtGetNextThread(_process, current, ThreadAccess, 0, 0, out var next) == 0)
        {
            opened.Add(next);
            current = next;
            var id = GetThreadId(next);
            if (!seen.Add(id) || _threads.ContainsKey(id))
                continue;
            var thread = new SampledThread(next, id, GetStackBase(next));
            _ = QueryThreadCycleTime(next, out var cycles);
            thread.LastCycles = cycles;
            _threads[id] = thread;
        }

        foreach (var handle in opened)
        {
            if (!_threads.TryGetValue(GetThreadId(handle), out var thread) || thread.Handle != handle)
                CloseHandle(handle);
        }
        foreach (var thread in _threads.Values.Where(t => !seen.Contains(t.Id)).ToList())
        {
            CloseHandle(thread.Handle);
            _threads.Remove(thread.Id);
        }
    }

    // NT_TIB.StackBase in the thread's TEB
    private ulong GetStackBase(IntPtr thread)
    {
        Span<byte> basicInfo = stackalloc byte[48];
        if (NtQueryInformationThread(thread, 0, ref MemoryMarshal.GetReference(basicInfo), basicInfo.Length, out _) != 0)
            return 0;
        var teb = BinaryPrimitives.ReadUInt64LittleEndian(basicInfo[8..]);
        return ReadRemote(teb + 8, 8) is { } value ? BinaryPrimitives.ReadUInt64LittleEndian(value) : 0;
    }

    // PEB.ImageBaseAddress; available before the loader has run, unlike the module list
    private ulong GetImageBase()
    {
        Span<byte> basicInfo = stackalloc byte[48];
        if (NtQueryInformationProcess(_process, 0, ref MemoryMarshal.GetReference(basicInfo), basicInfo.Length, out _) != 0)
            return 0;
        var peb = BinaryPrimitives.ReadUInt64LittleEndian(basicInfo[8..]);
        return ReadRemote(peb + 0x10, 8) is { } value ? BinaryPrimitives.ReadUInt64LittleEndian(value) : 0;
    }

    // Thread cycle counts tick at a fixed reference rate; measure it against the performance counter
    private static long MeasureCyclesPerMicrosecond()
    {
        var thread = GetCurrentThread();
        _ = QueryThreadCycleTime(thread, out var startCycles);
        var start = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(start).TotalMilliseconds < 2)
        {
        }
        _ = QueryThreadCycleTime(thread, out var endCycles);
        var elapsedUs = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
        return Math.Max(1, (long)((endCycles - startCycles) / elapsedUs));
    }

    // Same clock as the native sampler and EventPipe: QueryPerformanceCounter in nanoseconds
    private static long GetTimestampNs()
    {
        var ticks = Stopwatch.GetTimestamp();
        var frequency = Stopwatch.Frequency;
        return (ticks / frequency * 1_000_000_000L) + (ticks % frequency * 1_000_000_000L / frequency);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ModuleInfo
    {
        public IntPtr BaseOfDll;
        public uint SizeOfImage;
        public IntPtr EntryPoint;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetThreadId(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint SuspendThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetThreadContext(IntPtr thread, IntPtr context);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryThreadCycleTime(IntPtr thread, out ulong cycles);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(IntPtr process, ulong address, ref byte buffer, nuint size, out nuint read);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool K32EnumProcessModulesEx(IntPtr process, [Out] IntPtr[] modules, int size, out int needed, uint filter);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool K32GetModuleInformation(IntPtr process, IntPtr module, out ModuleInfo info, int size);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWaitableTimerExW(IntPtr attributes, string? name, uint flags, uint access);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWaitableTimer(IntPtr timer, ref long dueTime, int period, IntPtr completion, IntPtr argument,
        [MarshalAs(UnmanagedType.Bool)] bool resume);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForMultipleObjects(uint count, IntPtr[] handles, [MarshalAs(UnmanagedType.Bool)] bool waitAll, uint milliseconds);

    [DllImport("ntdll.dll")]
    private static extern int NtGetNextThread(IntPtr process, IntPtr thread, uint access, uint attributes, uint flags, out IntPtr next);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(IntPtr thread, int infoClass, ref byte info, int length, out int returned);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int infoClass, ref byte info, int length, out int returned);
}
