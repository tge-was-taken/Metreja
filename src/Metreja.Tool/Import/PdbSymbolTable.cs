using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Metreja.Tool.Import;

/// <summary>
/// Function and MethodTable symbols of a Windows executable, read by DbgHelp from the .pdb next to it.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PdbSymbolTable : ISymbolTable
{
    private const uint SymOptFailCriticalErrors = 0x200;
    private const uint SymOptNoPrompts = 0x80000;
    private const uint SymTypePdb = 3;
    private const ulong LoadBase = 0x10000000;
    private const int SymbolInfoSize = 88;
    private const int MaxNameLength = 1024;
    private const int ModuleInfoSize = 3264;

    private static int s_nextHandle = 0x4D45;

    private readonly IntPtr _session;
    private readonly Dictionary<ulong, (ulong Start, string Name)?> _functions = [];
    private readonly byte[] _symbolInfo = new byte[SymbolInfoSize + (MaxNameLength * 2)];

    private PdbSymbolTable(IntPtr session) => _session = session;

    // DbgHelp does not count symbols cheaply; Load fails when no .pdb was found
    public int FunctionCount => 1;

    public static PdbSymbolTable Load(string binaryPath)
    {
        // Any unique value works as the session handle when no process is attached
        var session = new IntPtr(Interlocked.Increment(ref s_nextHandle));
        _ = SymSetOptions(SymOptFailCriticalErrors | SymOptNoPrompts);
        if (!SymInitializeW(session, Path.GetDirectoryName(Path.GetFullPath(binaryPath)), false))
            throw new InvalidDataException($"DbgHelp SymInitialize failed: error {Marshal.GetLastPInvokeError()}");

        var table = new PdbSymbolTable(session);
        if (SymLoadModuleExW(session, IntPtr.Zero, binaryPath, null, LoadBase, 0, IntPtr.Zero, 0) == 0)
        {
            var error = Marshal.GetLastPInvokeError();
            table.Dispose();
            throw new InvalidDataException($"DbgHelp could not load {binaryPath}: error {error}");
        }

        var moduleInfo = new byte[ModuleInfoSize];
        BinaryPrimitives.WriteInt32LittleEndian(moduleInfo, ModuleInfoSize);
        if (!SymGetModuleInfoW64(session, LoadBase, moduleInfo) || BinaryPrimitives.ReadUInt32LittleEndian(moduleInfo.AsSpan(32)) != SymTypePdb)
        {
            table.Dispose();
            throw new InvalidDataException($"No .pdb found for {binaryPath}. Keep the .pdb that Native AOT publish writes next to the executable.");
        }
        return table;
    }

    public (ulong Start, string Name)? FindFunction(ulong offset)
    {
        if (_functions.TryGetValue(offset, out var cached))
            return cached;

        (ulong Start, string Name)? result = null;
        if (Lookup(offset) is { } symbol && (symbol.Size == 0 || symbol.Displacement < symbol.Size))
            result = (offset - symbol.Displacement, symbol.Name);
        _functions[offset] = result;
        return result;
    }

    public string? FindMethodTable(ulong offset) =>
        Lookup(offset) is { Displacement: 0 } symbol ? GetMethodTableName(symbol.Name) : null;

    public void Dispose() => SymCleanup(_session);

    // The MethodTable of a type is emitted as the C++ vtable symbol of a class with the mangled type name
    internal static string? GetMethodTableName(string symbol)
    {
        if (ElfSymbolTable.TryGetMethodTableName(symbol) is { } itanium)
            return itanium;
        // MSVC form ??_7<name>@@6B@
        if (symbol.StartsWith("??_7", StringComparison.Ordinal) && symbol.EndsWith("@@6B@", StringComparison.Ordinal))
            return symbol[4..^5];
        return null;
    }

    private (string Name, ulong Displacement, uint Size)? Lookup(ulong offset)
    {
        Array.Clear(_symbolInfo);
        BinaryPrimitives.WriteInt32LittleEndian(_symbolInfo, SymbolInfoSize);
        BinaryPrimitives.WriteInt32LittleEndian(_symbolInfo.AsSpan(80), MaxNameLength);
        if (!SymFromAddrW(_session, LoadBase + offset, out var displacement, _symbolInfo))
            return null;

        var size = BinaryPrimitives.ReadUInt32LittleEndian(_symbolInfo.AsSpan(28));
        var nameLength = Math.Min(BinaryPrimitives.ReadInt32LittleEndian(_symbolInfo.AsSpan(76)), MaxNameLength);
        var name = MemoryMarshal.Cast<byte, char>(_symbolInfo.AsSpan(84, nameLength * 2)).ToString();
        return (name, displacement, size);
    }

    [DllImport("dbghelp.dll", SetLastError = true)]
    private static extern uint SymSetOptions(uint options);

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SymInitializeW(IntPtr process, string? searchPath, [MarshalAs(UnmanagedType.Bool)] bool invadeProcess);

    [DllImport("dbghelp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern ulong SymLoadModuleExW(IntPtr process, IntPtr file, string imageName, string? moduleName,
        ulong baseOfDll, uint dllSize, IntPtr data, uint flags);

    [DllImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SymGetModuleInfoW64(IntPtr process, ulong address, [In, Out] byte[] moduleInfo);

    [DllImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SymFromAddrW(IntPtr process, ulong address, out ulong displacement, [In, Out] byte[] symbolInfo);

    [DllImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SymCleanup(IntPtr process);
}
