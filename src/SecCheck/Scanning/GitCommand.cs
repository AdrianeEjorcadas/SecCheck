using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace SecCheck.Scanning;

/// <summary>
/// Runs git, only to read. The settings of a scanned repository can name programs that git then starts, and a partial
/// clone makes git download what is missing. Both are switched off here.
/// </summary>
public static class GitCommand
{
    private static readonly string[] SafeOptions =
    [
        "--no-replace-objects",
        "-c", "core.fsmonitor=false",
        "-c", "log.showSignature=false"
    ];

    private static readonly string? Program = InstalledProgram.Find("git");

    /// <summary>Null when git is not installed or cannot be started.</summary>
    public static (int ExitCode, string Output)? Run(string repository, params string[] arguments)
    {
        using var process = Start(repository, arguments);
        if (process is null)
            return null;

        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, output);
    }

    /// <summary>For a command that gets questions on its input and answers them on its output.</summary>
    public static Process? Start(string repository, params string[] arguments)
    {
        if (Program is null)
            return null;

        var start = new ProcessStartInfo(Program)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var argument in (string[])["-C", repository, .. SafeOptions, .. arguments])
            start.ArgumentList.Add(argument);

        // Older versions of git do not know the first one. With the second, no way to download is allowed.
        start.Environment["GIT_NO_LAZY_FETCH"] = "1";
        start.Environment["GIT_ALLOW_PROTOCOL"] = "none";

        try
        {
            var process = Process.Start(start)!;
            process.ErrorDataReceived += (_, _) => { };
            process.BeginErrorReadLine();
            return process;
        }
        catch (Win32Exception)
        {
            return null; // The file is there, but cannot be started.
        }
    }
}
