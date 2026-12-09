using System.Buffers.Binary;
using System.Text;

namespace Metreja.Tool.Import;

/// <summary>
/// Function and MethodTable symbols from the .symtab of a 64-bit little-endian ELF file.
/// </summary>
internal sealed class ElfSymbolTable : ISymbolTable
{
    private const uint SectionTypeSymtab = 2;
    private const byte SymbolTypeFunc = 2;
    private const string MethodTablePrefix = "_ZTV";

    private readonly ulong[] _starts;
    private readonly ulong[] _ends;
    private readonly string[] _names;
    private readonly Dictionary<ulong, string> _methodTables;

    private ElfSymbolTable(List<(ulong Start, ulong Size, string Name)> functions, Dictionary<ulong, string> methodTables)
    {
        functions.Sort((a, b) => a.Start.CompareTo(b.Start));
        _starts = new ulong[functions.Count];
        _ends = new ulong[functions.Count];
        _names = new string[functions.Count];
        for (var i = 0; i < functions.Count; i++)
        {
            _starts[i] = functions[i].Start;
            _ends[i] = functions[i].Start + Math.Max(functions[i].Size, 1);
            _names[i] = functions[i].Name;
        }
        _methodTables = methodTables;
    }

    public int FunctionCount => _names.Length;

    public void Dispose()
    {
    }

    /// <summary>
    /// Loads symbols from the binary, or from its NativeAOT debug file (binary.dbg) when the binary is stripped.
    /// </summary>
    public static ElfSymbolTable Load(string binaryPath)
    {
        var table = TryLoad(binaryPath);
        if (table is null && File.Exists(binaryPath + ".dbg"))
            table = TryLoad(binaryPath + ".dbg");
        return table ?? throw new InvalidDataException(
            $"No symbol table in {binaryPath} or {binaryPath}.dbg. Publish with StripSymbols=false or keep the .dbg file next to the binary.");
    }

    /// <summary>
    /// Returns the start address and name of the function containing the address, or null.
    /// </summary>
    public (ulong Start, string Name)? FindFunction(ulong offset)
    {
        var index = Array.BinarySearch(_starts, offset);
        if (index < 0)
            index = ~index - 1;
        if (index < 0 || offset >= _ends[index])
            return null;
        return (_starts[index], _names[index]);
    }

    /// <summary>
    /// Returns the mangled type name of the MethodTable at the address, or null.
    /// </summary>
    public string? FindMethodTable(ulong offset) => _methodTables.GetValueOrDefault(offset);

    private static ElfSymbolTable? TryLoad(string path)
    {
        var data = File.ReadAllBytes(path);
        if (data.Length < 64 || data[0] != 0x7F || data[1] != (byte)'E' || data[2] != (byte)'L' || data[3] != (byte)'F')
            throw new InvalidDataException($"{path} is not an ELF file");
        if (data[4] != 2 || data[5] != 1)
            throw new InvalidDataException($"{path}: only 64-bit little-endian ELF files are supported");

        var span = data.AsSpan();
        var sectionOffset = (int)BinaryPrimitives.ReadUInt64LittleEndian(span[0x28..]);
        var sectionSize = BinaryPrimitives.ReadUInt16LittleEndian(span[0x3A..]);
        var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(span[0x3C..]);

        for (var i = 0; i < sectionCount; i++)
        {
            var section = span[(sectionOffset + (i * sectionSize))..];
            if (BinaryPrimitives.ReadUInt32LittleEndian(section[4..]) != SectionTypeSymtab)
                continue;

            var symOffset = (int)BinaryPrimitives.ReadUInt64LittleEndian(section[24..]);
            var symSize = (int)BinaryPrimitives.ReadUInt64LittleEndian(section[32..]);
            var link = (int)BinaryPrimitives.ReadUInt32LittleEndian(section[40..]);
            var entrySize = (int)BinaryPrimitives.ReadUInt64LittleEndian(section[56..]);
            var strings = span[(sectionOffset + (link * sectionSize))..];
            var strOffset = (int)BinaryPrimitives.ReadUInt64LittleEndian(strings[24..]);

            return ReadSymbols(span.Slice(symOffset, symSize), entrySize, span[strOffset..]);
        }

        return null;
    }

    private static ElfSymbolTable ReadSymbols(ReadOnlySpan<byte> symbols, int entrySize, ReadOnlySpan<byte> strings)
    {
        var functions = new List<(ulong Start, ulong Size, string Name)>();
        var methodTables = new Dictionary<ulong, string>();

        for (var offset = 0; offset + entrySize <= symbols.Length; offset += entrySize)
        {
            var entry = symbols[offset..];
            var nameOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(entry);
            var type = (byte)(entry[4] & 0xF);
            var sectionIndex = BinaryPrimitives.ReadUInt16LittleEndian(entry[6..]);
            var value = BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]);
            var size = BinaryPrimitives.ReadUInt64LittleEndian(entry[16..]);
            if (nameOffset == 0 || sectionIndex == 0 || value == 0)
                continue;

            var nameBytes = strings[nameOffset..];
            var name = Encoding.UTF8.GetString(nameBytes[..nameBytes.IndexOf((byte)0)]);

            if (type == SymbolTypeFunc)
                functions.Add((value, size, name));
            else if (TryGetMethodTableName(name) is { } typeName)
                methodTables.TryAdd(value, typeName);
        }

        FoldOverloadSuffixes(functions);
        return new ElfSymbolTable(functions, methodTables);
    }

    /// <summary>
    /// ILC appends _&lt;n&gt; to overloads after the first; folds them back so overloads aggregate as in JIT traces.
    /// </summary>
    internal static void FoldOverloadSuffixes(List<(ulong Start, ulong Size, string Name)> functions)
    {
        var names = functions.Select(f => f.Name).ToHashSet(StringComparer.Ordinal);
        for (var i = 0; i < functions.Count; i++)
        {
            var name = functions[i].Name;
            var underscore = name.LastIndexOf('_');
            if (underscore > 0 && underscore < name.Length - 1 && !name.AsSpan(underscore + 1).ContainsAnyExceptInRange('0', '9')
                && names.Contains(name[..underscore]))
            {
                functions[i] = functions[i] with { Name = name[..underscore] };
            }
        }
    }

    /// <summary>
    /// MethodTable symbols use the C++ vtable form _ZTV&lt;length&gt;&lt;name&gt;; returns the name or null.
    /// </summary>
    internal static string? TryGetMethodTableName(string symbol)
    {
        if (!symbol.StartsWith(MethodTablePrefix, StringComparison.Ordinal))
            return null;
        var name = symbol[MethodTablePrefix.Length..];
        var digits = 0;
        while (digits < name.Length && char.IsAsciiDigit(name[digits]))
            digits++;
        return name[digits..];
    }
}
