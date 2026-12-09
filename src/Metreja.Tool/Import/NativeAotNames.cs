using System.Text.RegularExpressions;

namespace Metreja.Tool.Import;

internal readonly record struct ManagedMethod(string Asm, string Ns, string Cls, string M);

/// <summary>
/// Splits NativeAOT symbol names (Assembly_Namespace_Type__Method) into assembly, namespace, class and method.
/// </summary>
/// <remarks>
/// ILC replaces '.' with '_', so the assembly/namespace boundary is a guess: a known assembly name wins,
/// then the first repeat of the leading segment (IdbParser_IdbParser_Id0 is assembly IdbParser), then the
/// first segment.
/// </remarks>
internal sealed class NativeAotNames(IEnumerable<string> knownAssemblies)
{
    private const string CoreLib = "System.Private.CoreLib";

    private static readonly Dictionary<string, string> s_coreLibShortNames = new(StringComparer.Ordinal)
    {
        ["Object"] = "Object", ["String"] = "String", ["Char"] = "Char", ["Bool"] = "Boolean",
        ["Int8"] = "SByte", ["UInt8"] = "Byte", ["Int16"] = "Int16", ["UInt16"] = "UInt16",
        ["Int32"] = "Int32", ["UInt32"] = "UInt32", ["Int64"] = "Int64", ["UInt64"] = "UInt64",
        ["IntPtr"] = "IntPtr", ["UIntPtr"] = "UIntPtr", ["Single"] = "Single", ["Double"] = "Double",
        ["Void"] = "Void",
    };

    private static readonly Regex s_stateMachinePattern = new(@"^_?(.+?)_d__(\d+)__MoveNext$", RegexOptions.CultureInvariant);

    private readonly (string Prefix, string Name)[] _knownAssemblies =
    [
        .. knownAssemblies
            .Where(a => a.Length > 0 && !a.Contains('*'))
            .Select(a => (a.Replace('.', '_') + "_", a))
            .OrderByDescending(a => a.Item1.Length)
    ];

    /// <summary>
    /// Parses a managed method symbol, or returns null for runtime and native symbols.
    /// </summary>
    public ManagedMethod? ParseMethod(string symbol)
    {
        if (symbol.Length == 0 || symbol[0] == '_')
            return null;

        var name = StripWrapperPrefix(symbol);
        var separator = IndexOfTopLevel(name, "__");
        if (separator <= 0 || separator + 2 >= name.Length)
            return null;

        var (asm, ns, cls) = ParseType(name[..separator]);
        var method = name[(separator + 2)..];

        // <Name>d__N.MoveNext is mangled as _Name_d__N__MoveNext after the outer type; report it like the
        // CLR profiler does for async state machines: class <Name>d__N, method Name
        var stateMachine = s_stateMachinePattern.Match(method);
        if (stateMachine.Success)
        {
            var original = stateMachine.Groups[1].Value;
            return new ManagedMethod(asm, ns, $"<{original}>d__{stateMachine.Groups[2].Value}", original);
        }

        var genericArgs = IndexOfTopLevel(method, "<");
        if (genericArgs > 0)
            method = method[..genericArgs];
        method = method switch
        {
            "_ctor" => ".ctor",
            "_cctor" => ".cctor",
            _ => method,
        };

        return new ManagedMethod(asm, ns, cls, method);
    }

    /// <summary>
    /// Formats a mangled type name (from a MethodTable symbol) as Namespace.Type, with [] for arrays.
    /// </summary>
    public string FormatTypeName(string mangled)
    {
        if (mangled.StartsWith("__Array<", StringComparison.Ordinal) && mangled.EndsWith('>'))
            return FormatTypeName(mangled["__Array<".Length..^1]) + "[]";

        var (_, ns, cls) = ParseType(StripWrapperPrefix(mangled));
        return ns.Length == 0 ? cls : $"{ns}.{cls}";
    }

    private (string Asm, string Ns, string Cls) ParseType(string type)
    {
        var genericArgs = IndexOfTopLevel(type, "<");
        if (genericArgs > 0)
            type = type[..genericArgs];

        if (s_coreLibShortNames.TryGetValue(type, out var shortName))
            return (CoreLib, "System", shortName);

        string asm;
        string rest;
        var known = Array.Find(_knownAssemblies, a => type.StartsWith(a.Prefix, StringComparison.Ordinal));
        if (known.Name is not null)
        {
            asm = known.Name;
            rest = type[known.Prefix.Length..];
        }
        else if (type.StartsWith("S_P_", StringComparison.Ordinal))
        {
            var end = type.IndexOf('_', 4);
            asm = "System.Private." + (end < 0 ? type[4..] : type[4..end]);
            rest = end < 0 ? "" : type[(end + 1)..];
        }
        else
        {
            var segments = type.Split('_');
            var split = Array.IndexOf(segments, segments[0], 1);
            if (split < 0 || split == segments.Length - 1)
                split = Math.Min(1, segments.Length - 1);
            asm = split == 0 ? "" : string.Join('.', segments[..split]);
            rest = string.Join('_', segments[split..]);
        }

        // Generic arity follows the type name as its own segment: List_1 is List`1
        var parts = new List<string>();
        foreach (var part in rest.Split('_'))
        {
            if (parts.Count > 0 && part.Length > 0 && !part.AsSpan().ContainsAnyExceptInRange('0', '9'))
                parts[^1] = $"{parts[^1]}`{part}";
            else
                parts.Add(part);
        }

        return (asm, string.Join('.', parts[..^1]), parts[^1]);
    }

    private static string StripWrapperPrefix(string name)
    {
        if (name.StartsWith("unbox_", StringComparison.Ordinal))
            name = name["unbox_".Length..];
        if (name.StartsWith("<Boxed>", StringComparison.Ordinal))
            name = name["<Boxed>".Length..];
        if (name.StartsWith("Boxed_", StringComparison.Ordinal))
            name = name["Boxed_".Length..];
        return name;
    }

    private static int IndexOfTopLevel(string value, string token)
    {
        var depth = 0;
        for (var i = 0; i <= value.Length - token.Length; i++)
        {
            var c = value[i];
            if (depth == 0 && string.CompareOrdinal(value, i, token, 0, token.Length) == 0 && (token != "<" || i > 0))
                return i;
            if (c == '<')
                depth++;
            else if (c == '>' && depth > 0)
                depth--;
        }
        return -1;
    }
}
