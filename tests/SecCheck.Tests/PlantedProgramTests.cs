using System.Diagnostics;

namespace SecCheck.Tests;

/// <summary>
/// A scanned project can contain anything, also a program with the name of one that SecCheck uses. These tests start the
/// real program, because the current folder and the environment belong to a whole process.
/// </summary>
public sealed class PlantedProgramTests : IDisposable
{
    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Git_in_the_scanned_folder_is_not_started()
    {
        _folder.With("appsettings.json", """{ "Jwt": { "Key": "s3cret" } }""").WithGit("appsettings.json");
        PlantFailingProgram("git");

        var output = RunInside(_folder.Root, ["."]);

        // Critical means that git tracks the file, and only the real git knows that. The planted one always fails.
        Assert.Contains("[CRITICAL] SEC001", output);
    }

    [Fact]
    public void Npm_that_cannot_be_started_is_named_in_the_report()
    {
        using var programs = new TestFolder();
        // Linux does not start a file without the right to run, and Windows not one that is still open for writing.
        using var npm = new FileStream(
            Path.Combine(programs.Root, NpmFile), FileMode.Create, FileAccess.Write, FileShare.None);

        Assert.Contains("npm could not be started", AuditWith(programs.Root));
    }

    private static string NpmFile => OperatingSystem.IsWindows() ? "npm.cmd" : "npm";

    /// <summary>Uses the npm in the given folder. Nothing else in the project makes the scan go online.</summary>
    private string AuditWith(string programs)
    {
        _folder.With("package.json", """{ "dependencies": { "a": "1.0.0" } }""").With("package-lock.json", """
            { "packages": { "": { "dependencies": { "a": "1.0.0" } }, "node_modules/a": { "version": "1.0.0" } } }
            """);
        return RunInside(_folder.Root, [".", "--online"], programs);
    }

    private void PlantFailingProgram(string name)
    {
        if (OperatingSystem.IsWindows())
        {
            // Harmless, and fails when it gets arguments.
            File.Copy(Path.Combine(Environment.SystemDirectory, "hostname.exe"), Path.Combine(_folder.Root, $"{name}.exe"));
            return;
        }

        _folder.With(name, "#!/bin/sh\nexit 1\n");
        File.SetUnixFileMode(
            Path.Combine(_folder.Root, name), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    /// <param name="programs">A folder that comes before all others in PATH.</param>
    private static string RunInside(string folder, string[] arguments, string? programs = null)
    {
        var program = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "SecCheck.exe" : "SecCheck");
        var start = new ProcessStartInfo(program, arguments)
        {
            WorkingDirectory = folder,
            RedirectStandardOutput = true,
            UseShellExecute = false
        };
        // Some shells set this to protect themselves. Most computers do not have it, and it would hide the problem.
        start.Environment.Remove("NoDefaultCurrentDirectoryInExePath");
        if (programs is not null)
            start.Environment["PATH"] = programs + Path.PathSeparator + start.Environment["PATH"];

        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return output;
    }
}
