using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace Metreja.AotTestApp;

public static class Program
{
    public static int Main()
    {
        // Long enough for a few hundred 1 ms EventPipe samples
        var sw = Stopwatch.StartNew();
        long total = 0;
        var iteration = 0;
        while (sw.ElapsedMilliseconds < 500)
            total += Workload.Outer(iteration++);

        GC.Collect();
        Console.WriteLine($"Iterations: {iteration}, Total: {total}");
        return 0;
    }
}

public static class Workload
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static long Outer(int seed) => Middle(seed) + Middle(seed + 1);

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static long Middle(int seed)
    {
        var text = seed.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Inner(seed) + text.Length;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    public static long Inner(int seed)
    {
        long value = seed;
        for (var i = 0; i < 20_000; i++)
            value = (value * 31) ^ i;
        return value;
    }
}
