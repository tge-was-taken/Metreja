using System.Buffers.Binary;
using System.Text;
using Metreja.Tool.Import;

namespace Metreja.IntegrationTests.Tests;

public class ImportFormatTests
{
    [Fact]
    public void SampleFile_ParsesHeaderAndSamples()
    {
        string[] lines =
        [
            "metreja-samples 1",
            "pid 4242",
            "interval-us 100",
            "module 100000000 /app/App",
            "s 7 5000 100000abc 100000abd",
            "s 7 6000 100000abe",
            "s 7", // cut short by process exit
        ];

        var file = SampleFile.Parse(lines, "trace.samples");

        Assert.Equal(4242, file.ProcessId);
        Assert.Equal(100_000, file.IntervalNs);
        Assert.Equal(0x100000000UL, file.ModuleBase);
        Assert.Equal("/app/App", file.ModulePath);
        Assert.Equal(2, file.Samples.Count);
        Assert.Equal([0x100000abcUL, 0x100000abdUL], file.Samples[0].Addresses);
        Assert.Equal(6000, file.Samples[1].TsNs);
    }

    [Fact]
    public void SampleFile_RejectsForeignFile()
    {
        Assert.Throws<InvalidDataException>(() => SampleFile.Parse(["not metreja"], "x.samples"));
    }

    [Fact]
    public void MachOSymbolTable_ReadsFunctionsAndMethodTables()
    {
        var image = BuildMachO(
            textAddress: 0x100000000,
            symbols:
            [
                (0x100000010, 0x0F, 1, "_App_App_Program__Main"),
                (0x100000040, 0x0F, 1, "_App_App_Workload__Inner"),
                // vtable of App.Workload, in the data section: _ZTV<length><NativeAot name>
                (0x100000080, 0x0F, 2, "__ZTV12App_Workload"),
            ]);

        var table = MachOSymbolTable.Read(image, "synthetic");

        Assert.Equal(0x10UL, table.FindFunction(0x18)!.Value.Start);
        Assert.Equal("App_App_Program__Main", table.FindFunction(0x18)!.Value.Name);
        Assert.Equal("App_App_Workload__Inner", table.FindFunction(0x40)!.Value.Name);
        Assert.Null(table.FindFunction(0x100));
        Assert.Equal("App_Workload", table.FindMethodTable(0x80));
    }

    [Theory]
    [InlineData("??_7IdbParser_IdbParser_Id0_BTree@@6B@", "IdbParser_IdbParser_Id0_BTree")]
    [InlineData("??_7String@@6B@", "String")]
    [InlineData("App_App_Program__Main", null)]
    [InlineData("_ZTV12App_Workload", "App_Workload")]
    [InlineData("_ZTVN3App8WorkloadE", "N3App8WorkloadE")]
    [InlineData("??_7Incomplete", null)]
    public void MethodTableNames_ParseVtableSymbols(string symbol, string? expected)
    {
        Assert.Equal(expected, MethodTableNames.FromVtableSymbol(symbol));
    }

    // 64-bit little-endian Mach-O with one __TEXT segment (two sections) and an LC_SYMTAB
    private static byte[] BuildMachO(ulong textAddress, (ulong Value, byte Type, byte Section, string Name)[] symbols)
    {
        const int headerSize = 32;
        const int segmentSize = 72 + (2 * 80);
        const int symtabSize = 24;
        var commandSize = segmentSize + symtabSize;
        var symbolOffset = headerSize + commandSize;
        var stringOffset = symbolOffset + (symbols.Length * 16);

        var strings = new List<byte>();
        var stringIndices = new List<int>();
        foreach (var (_, _, _, name) in symbols)
        {
            stringIndices.Add(strings.Count);
            strings.AddRange(Encoding.ASCII.GetBytes(name));
            strings.Add(0);
        }

        var image = new byte[stringOffset + strings.Count];
        var span = image.AsSpan();
        BinaryPrimitives.WriteUInt32LittleEndian(span, 0xFEEDFACF); // MH_MAGIC_64
        BinaryPrimitives.WriteUInt32LittleEndian(span[4..], 0x0100000C); // CPU_TYPE_ARM64
        BinaryPrimitives.WriteUInt32LittleEndian(span[12..], 0x2); // MH_EXECUTE
        BinaryPrimitives.WriteUInt32LittleEndian(span[16..], 2); // ncmds
        BinaryPrimitives.WriteUInt32LittleEndian(span[20..], (uint)commandSize);

        var command = span[headerSize..];
        BinaryPrimitives.WriteUInt32LittleEndian(command, 0x19); // LC_SEGMENT_64
        BinaryPrimitives.WriteUInt32LittleEndian(command[4..], segmentSize);
        Encoding.ASCII.GetBytes("__TEXT").CopyTo(command[8..]);
        BinaryPrimitives.WriteUInt64LittleEndian(command[24..], textAddress); // vmaddr
        BinaryPrimitives.WriteUInt32LittleEndian(command[64..], 2); // nsects
        WriteSection(command[72..], "__text");
        WriteSection(command[152..], "__const");

        var symtab = span[(headerSize + segmentSize)..];
        BinaryPrimitives.WriteUInt32LittleEndian(symtab, 0x2); // LC_SYMTAB
        BinaryPrimitives.WriteUInt32LittleEndian(symtab[4..], symtabSize);
        BinaryPrimitives.WriteUInt32LittleEndian(symtab[8..], (uint)symbolOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(symtab[12..], (uint)symbols.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(symtab[16..], (uint)stringOffset);

        for (var i = 0; i < symbols.Length; i++)
        {
            var entry = span[(symbolOffset + (i * 16))..];
            BinaryPrimitives.WriteUInt32LittleEndian(entry, (uint)stringIndices[i]);
            entry[4] = symbols[i].Type;
            entry[5] = symbols[i].Section;
            BinaryPrimitives.WriteUInt64LittleEndian(entry[8..], symbols[i].Value);
        }
        strings.CopyTo(image.AsSpan(stringOffset));
        return image;
    }

    private static void WriteSection(Span<byte> section, string name)
    {
        Encoding.ASCII.GetBytes(name).CopyTo(section);
    }
}
