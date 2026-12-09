namespace Metreja.Tool.Import;

/// <summary>
/// Function and MethodTable symbols of a Native AOT executable. Addresses are offsets from the image load address.
/// </summary>
internal interface ISymbolTable : IDisposable
{
    int FunctionCount { get; }

    /// <summary>
    /// Returns the start offset and name of the function containing the offset, or null.
    /// </summary>
    (ulong Start, string Name)? FindFunction(ulong offset);

    /// <summary>
    /// Returns the mangled type name of the MethodTable at the offset, or null.
    /// </summary>
    string? FindMethodTable(ulong offset);
}

internal static class SymbolTable
{
    /// <summary>
    /// Loads the symbols of an ELF (Linux), Mach-O (macOS) or PE (Windows, through DbgHelp and the .pdb) executable.
    /// </summary>
    public static ISymbolTable Load(string binaryPath)
    {
        Span<byte> magic = stackalloc byte[4];
        using (var stream = File.OpenRead(binaryPath))
        {
            if (stream.ReadAtLeast(magic, 4, throwOnEndOfStream: false) < 4)
                throw new InvalidDataException($"{binaryPath} is not an executable.");
        }

        if (magic.SequenceEqual("\u007FELF"u8))
            return ElfSymbolTable.Load(binaryPath);
        if (MachOSymbolTable.IsMachO(magic))
            return MachOSymbolTable.Load(binaryPath);
        if (magic[0] == (byte)'M' && magic[1] == (byte)'Z')
        {
            if (!OperatingSystem.IsWindows())
                throw new InvalidDataException($"{binaryPath} is a Windows executable; import its trace on Windows, where DbgHelp reads the .pdb.");
            return PdbSymbolTable.Load(binaryPath);
        }
        throw new InvalidDataException($"{binaryPath} is not an ELF, Mach-O or PE executable.");
    }
}
