using Metreja.Tool.Import;

namespace Metreja.IntegrationTests.Tests;

public class NativeAotNamesTests
{
    private static readonly NativeAotNames Names = new(["Metreja.AotTestApp", "System.*"]);

    [Theory]
    [InlineData("IdbParser_IdbParser_Id0_BTree__TryGetValue", "IdbParser", "IdbParser.Id0", "BTree", "TryGetValue")]
    [InlineData("idbdump_ApiDump__PrintFunctions", "idbdump", "", "ApiDump", "PrintFunctions")]
    [InlineData("Metreja_AotTestApp_Metreja_AotTestApp_Workload__Inner", "Metreja.AotTestApp", "Metreja.AotTestApp", "Workload", "Inner")]
    [InlineData("Metreja_AotTestApp_Other_Workload__Inner", "Metreja.AotTestApp", "Other", "Workload", "Inner")]
    [InlineData("System_Console_System_ConsolePal__Write", "System.Console", "System", "ConsolePal", "Write")]
    [InlineData("S_P_CoreLib_System_Collections_Generic_Dictionary_2<UInt64__Int32>__TryGetValue", "System.Private.CoreLib", "System.Collections.Generic", "Dictionary`2", "TryGetValue")]
    [InlineData("String__Concat", "System.Private.CoreLib", "System", "String", "Concat")]
    [InlineData("IdbParser_IdbParser_Id0_BTree___ctor", "IdbParser", "IdbParser.Id0", "BTree", ".ctor")]
    [InlineData("unbox_IdbParser_IdbParser_Id0_Key__Equals", "IdbParser", "IdbParser.Id0", "Key", "Equals")]
    [InlineData("idbdump_DumpTool__RunAsync_d__2__MoveNext", "idbdump", "", "<RunAsync>d__2", "RunAsync")]
    public void ParseMethod_SplitsManagedSymbol(string symbol, string asm, string ns, string cls, string method)
    {
        Assert.Equal(new ManagedMethod(asm, ns, cls, method), Names.ParseMethod(symbol));
    }

    [Theory]
    [InlineData("RhpNewFast")]
    [InlineData("__GetNonGCStaticBase_S_P_CoreLib_System_Console")]
    [InlineData("_ZN6Thread7HijackEv")]
    [InlineData("memmove")]
    public void ParseMethod_ReturnsNullForNativeSymbols(string symbol)
    {
        Assert.Null(Names.ParseMethod(symbol));
    }

    [Theory]
    [InlineData("String", "System.String")]
    [InlineData("__Array<UInt8>", "System.Byte[]")]
    [InlineData("__Array<__Array<Char>>", "System.Char[][]")]
    [InlineData("S_P_CoreLib_System_Collections_Generic_List_1<Int32>", "System.Collections.Generic.List`1")]
    [InlineData("Boxed_UInt64", "System.UInt64")]
    [InlineData("IdbParser_IdbParser_Id0_BTree", "IdbParser.Id0.BTree")]
    public void FormatTypeName_FormatsMethodTableSymbol(string mangled, string expected)
    {
        Assert.Equal(expected, Names.FormatTypeName(mangled));
    }
}
