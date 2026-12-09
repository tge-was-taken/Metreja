using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace Metreja.Tool.Import;

/// <summary>
/// Function and MethodTable symbols from the LC_SYMTAB of a 64-bit Mach-O file (macOS), or of its .dSYM.
/// </summary>
internal sealed class MachOSymbolTable : ISymbolTable
{
    private const uint Magic64 = 0xFEEDFACF;
    private const uint FatMagic = 0xCAFEBABE;
    private const uint CommandSymtab = 0x2;
    private const uint CommandSegment64 = 0x19;
    private const byte StabMask = 0xE0;
    private const byte TypeMask = 0x0E;
    private const byte TypeSection = 0x0E;
    private const int CpuTypeX64 = 0x01000007;
    private const int CpuTypeArm64 = 0x0100000C;

    private readonly ulong[] _starts;
    private readonly ulong[] _ends;
    private readonly string[] _names;
    private readonly Dictionary<ulong, string> _methodTables;

    private MachOSymbolTable(List<(ulong Start, ulong Size, string Name)> functions, Dictionary<ulong, string> methodTables)
    {
        _starts = [.. functions.Select(f => f.Start)];
        _ends = [.. functions.Select(f => f.Start + Math.Max(f.Size, 1))];
        _names = [.. functions.Select(f => f.Name)];
        _methodTables = methodTables;
    }

    public int FunctionCount => _names.Length;

    public void Dispose()
    {
    }

    public static bool IsMachO(ReadOnlySpan<byte> magic) =>
        BinaryPrimitives.ReadUInt32LittleEndian(magic) == Magic64 || BinaryPrimitives.ReadUInt32BigEndian(magic) == FatMagic;

    /// <summary>
    /// Loads symbols from the binary, or from binary.dSYM when the binary is stripped (the Native AOT default on macOS).
    /// </summary>
    public static MachOSymbolTable Load(string binaryPath)
    {
        var table = Read(File.ReadAllBytes(binaryPath), binaryPath);
        if (table.FunctionCount > 0)
            return table;

        var dsym = Path.Combine(binaryPath + ".dSYM", "Contents", "Resources", "DWARF", Path.GetFileName(binaryPath));
        if (File.Exists(dsym))
            table = Read(File.ReadAllBytes(dsym), dsym);
        return table.FunctionCount > 0 ? table : throw new InvalidDataException(
            $"No function symbols in {binaryPath} or {dsym}. Keep the .dSYM next to the binary or publish with StripSymbols=false.");
    }

    public (ulong Start, string Name)? FindFunction(ulong offset)
    {
        var index = Array.BinarySearch(_starts, offset);
        if (index < 0)
            index = ~index - 1;
        if (index < 0 || offset >= _ends[index])
            return null;
        return (_starts[index], _names[index]);
    }

    public string? FindMethodTable(ulong offset) => _methodTables.GetValueOrDefault(offset);

    internal static MachOSymbolTable Read(ReadOnlySpan<byte> data, string path)
    {
        if (data.Length >= 8 && BinaryPrimitives.ReadUInt32BigEndian(data) == FatMagic)
            data = SelectSlice(data, path);
        if (data.Length < 32 || BinaryPrimitives.ReadUInt32LittleEndian(data) != Magic64)
            throw new InvalidDataException($"{path}: only 64-bit little-endian Mach-O files are supported");

        var commandCount = BinaryPrimitives.ReadUInt32LittleEndian(data[16..]);
        var offset = 32;
        ulong textAddress = 0;
        var textSections = new HashSet<int>();
        var sectionIndex = 0;
        ReadOnlySpan<byte> symtab = default;

        for (var i = 0; i < commandCount && offset + 8 <= data.Length; i++)
        {
            var command = data[offset..];
            var kind = BinaryPrimitives.ReadUInt32LittleEndian(command);
            var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(command[4..]);
            if (kind == CommandSegment64)
            {
                var segmentName = ReadFixedString(command.Slice(8, 16));
                if (segmentName == "__TEXT")
                    textAddress = BinaryPrimitives.ReadUInt64LittleEndian(command[24..]);
                var sectionCount = (int)BinaryPrimitives.ReadUInt32LittleEndian(command[64..]);
                for (var s = 0; s < sectionCount; s++)
                {
                    // section_64 entries (80 bytes) follow the 72-byte segment_command_64
                    var section = command.Slice(72 + (s * 80), 80);
                    sectionIndex++;
                    if (ReadFixedString(section[..16]) == "__text" || (BinaryPrimitives.ReadUInt32LittleEndian(section[64..]) & 0x80000000) != 0)
                        textSections.Add(sectionIndex);
                }
            }
            else if (kind == CommandSymtab)
            {
                symtab = command[..24];
            }
            offset += size;
        }

        if (symtab.IsEmpty)
            return new MachOSymbolTable([], []);

        var symbolOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(symtab[8..]);
        var symbolCount = (int)BinaryPrimitives.ReadUInt32LittleEndian(symtab[12..]);
        var stringOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(symtab[16..]);
        var strings = data[stringOffset..];

        var starts = new List<(ulong Start, string Name)>();
        var methodTables = new Dictionary<ulong, string>();
        for (var i = 0; i < symbolCount; i++)
        {
            // nlist_64: n_strx u32, n_type u8, n_sect u8, n_desc u16, n_value u64
            var entry = data.Slice(symbolOffset + (i * 16), 16);
            var type = entry[4];
            if ((type & StabMask) != 0 || (type & TypeMask) != TypeSection)
                continue;
            var nameBytes = strings[(int)BinaryPrimitives.ReadUInt32LittleEndian(entry)..];
            var name = Encoding.UTF8.GetString(nameBytes[..nameBytes.IndexOf((byte)0)]);
            // C symbols carry a leading underscore on Darwin
            if (name.StartsWith('_'))
                name = name[1..];
            var value = BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]) - textAddress;

            if (textSections.Contains(entry[5]))
                starts.Add((value, name));
            else if (ElfSymbolTable.TryGetMethodTableName(name) is { } typeName)
                methodTables.TryAdd(value, typeName);
        }

        // nlist has no sizes: a function ends where the next one starts
        starts.Sort((a, b) => a.Start.CompareTo(b.Start));
        var functions = new List<(ulong Start, ulong Size, string Name)>(starts.Count);
        for (var i = 0; i < starts.Count; i++)
        {
            var end = i + 1 < starts.Count ? starts[i + 1].Start : starts[i].Start + 1;
            functions.Add((starts[i].Start, end - starts[i].Start, starts[i].Name));
        }
        ElfSymbolTable.FoldOverloadSuffixes(functions);
        return new MachOSymbolTable(functions, methodTables);
    }

    private static ReadOnlySpan<byte> SelectSlice(ReadOnlySpan<byte> data, string path)
    {
        var wanted = RuntimeInformation.ProcessArchitecture == Architecture.X64 ? CpuTypeX64 : CpuTypeArm64;
        var count = BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
        for (var i = 0; i < count; i++)
        {
            // fat_arch: cputype, cpusubtype, offset, size, align (big-endian u32 each)
            var arch = data.Slice(8 + (i * 20), 20);
            if (BinaryPrimitives.ReadInt32BigEndian(arch) == wanted)
                return data.Slice((int)BinaryPrimitives.ReadUInt32BigEndian(arch[8..]), (int)BinaryPrimitives.ReadUInt32BigEndian(arch[12..]));
        }
        throw new InvalidDataException($"{path}: no {RuntimeInformation.ProcessArchitecture} slice in the universal binary");
    }

    private static string ReadFixedString(ReadOnlySpan<byte> bytes)
    {
        var end = bytes.IndexOf((byte)0);
        return Encoding.ASCII.GetString(end < 0 ? bytes : bytes[..end]);
    }
}
