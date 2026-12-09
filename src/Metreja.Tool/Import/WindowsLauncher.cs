using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Metreja.Tool.Import;

/// <summary>
/// Starts a process suspended so a sampler can attach before its first instruction, then resumes it.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsLauncher
{
    private const uint CreateSuspended = 0x4;
    private const uint CreateUnicodeEnvironment = 0x400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Cb;
        public IntPtr Reserved;
        public IntPtr Desktop;
        public IntPtr Title;
        public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public short ShowWindow, Reserved2;
        public IntPtr Reserved3, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr Process;
        public IntPtr Thread;
        public int ProcessId;
        public int ThreadId;
    }

    /// <summary>
    /// Starts the executable with the given environment overrides and calls beforeResume with its process id while
    /// it is still suspended.
    /// </summary>
    public static Process Start(string exePath, IEnumerable<string> arguments, IReadOnlyDictionary<string, string> environment,
        Action<int> beforeResume)
    {
        var commandLine = new StringBuilder(Quote(exePath));
        foreach (var argument in arguments)
            commandLine.Append(' ').Append(Quote(argument));

        var startupInfo = new StartupInfo { Cb = Marshal.SizeOf<StartupInfo>() };
        var environmentBlock = BuildEnvironmentBlock(environment);
        // CreateProcessW may write to the command line buffer
        var commandLineBuffer = (commandLine.ToString() + '\0').ToCharArray();
        if (!CreateProcessW(null, commandLineBuffer, IntPtr.Zero, IntPtr.Zero, false, CreateSuspended | CreateUnicodeEnvironment,
                environmentBlock, null, ref startupInfo, out var info))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            // Opened before the process runs, so its exit code is still available after it exits
            var process = Process.GetProcessById(info.ProcessId);
            beforeResume(info.ProcessId);
            if (ResumeThread(info.Thread) == uint.MaxValue)
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            return process;
        }
        catch
        {
            TerminateProcess(info.Process, 1);
            throw;
        }
        finally
        {
            CloseHandle(info.Thread);
            CloseHandle(info.Process);
        }
    }

    private static string BuildEnvironmentBlock(IReadOnlyDictionary<string, string> overrides)
    {
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            variables[(string)entry.Key] = (string?)entry.Value ?? "";
        foreach (var (name, value) in overrides)
            variables[name] = value;

        var block = new StringBuilder();
        foreach (var (name, value) in variables)
            block.Append(name).Append('=').Append(value).Append('\0');
        return block.Append('\0').ToString();
    }

    // Quoting rules of CommandLineToArgvW
    private static string Quote(string argument)
    {
        if (argument.Length > 0 && argument.IndexOfAny([' ', '\t', '"']) < 0)
            return argument;

        var result = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var c in argument)
        {
            if (c == '\\')
            {
                backslashes++;
                continue;
            }
            result.Append('\\', c == '"' ? (backslashes * 2) + 1 : backslashes).Append(c);
            backslashes = 0;
        }
        return result.Append('\\', backslashes * 2).Append('"').ToString();
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(string? applicationName, char[] commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags, string environment,
        string? currentDirectory, ref StartupInfo startupInfo, out ProcessInformation processInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
