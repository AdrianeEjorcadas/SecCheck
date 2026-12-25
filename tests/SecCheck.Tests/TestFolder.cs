using System.Diagnostics;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests;

/// <summary>A project on disk that exists for one test.</summary>
public sealed class TestFolder : IDisposable
{
    public const string WebProject = """<Project Sdk="Microsoft.NET.Sdk.Web" />""";

    public const string TestProject = """
        <Project Sdk="Microsoft.NET.Sdk">
          <ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.14.1" /></ItemGroup>
        </Project>
        """;

    private readonly List<string> _junctions = [];

    public string Root { get; } = Directory.CreateTempSubdirectory("seccheck-").FullName;

    public TestFolder With(string relativePath, string text)
    {
        var path = Path.Combine(Root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
        return this;
    }

    public TestFolder WithLink(string relativePath, string target)
    {
        var path = Path.Combine(Root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.CreateSymbolicLink(path, target);
        return this;
    }

    /// <summary>On Windows this makes a junction, because that needs no extra rights.</summary>
    public TestFolder WithLinkedFolder(string relativePath, string target)
    {
        var path = Path.GetFullPath(Path.Combine(Root, relativePath)); // mklink does not know the / in a path.
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(path, target);
            return this;
        }

        using var process = Process.Start(
            new ProcessStartInfo("cmd", ["/c", "mklink", "/J", path, target]) { RedirectStandardOutput = true })!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
        _junctions.Add(path);
        return this;
    }

    public TestFolder WithGit(params string[] trackedFiles)
    {
        Git("init", "-q");
        foreach (var file in trackedFiles)
            Git("add", "-f", "--", file);
        return this;
    }

    public ScanResult Scan(params IRule[] rules) => Scanner.Scan(Root, rules);

    public void Dispose()
    {
        // Only the junction goes, not the folder behind it. Without this, Windows does not delete the folder it is in.
        foreach (var junction in _junctions)
            Directory.Delete(junction);

        // Git marks its object files read-only, and Windows does not delete those. A link can point outside this folder.
        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var file in Directory.EnumerateFiles(Root, "*", options))
            File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(Root, recursive: true);
    }

    /// <summary>Commits everything, and returns the short id.</summary>
    public string Commit(string repository = ".")
    {
        Git("-C", repository, "add", "-A");
        Git("-C", repository, "commit", "-q", "--allow-empty", "-m", "Change");
        return Git("-C", repository, "rev-parse", "HEAD")[..7];
    }

    public string Git(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("git", ["-C", Root, .. arguments])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            Environment =
            {
                // The settings of whoever runs the tests, such as signing, must not matter.
                ["GIT_CONFIG_GLOBAL"] = Path.Combine(Root, "no-such-file"),
                ["GIT_CONFIG_NOSYSTEM"] = "1",
                ["GIT_AUTHOR_NAME"] = "Test",
                ["GIT_AUTHOR_EMAIL"] = "test@example.com",
                ["GIT_COMMITTER_NAME"] = "Test",
                ["GIT_COMMITTER_EMAIL"] = "test@example.com",
                ["GIT_COMMITTER_DATE"] = "2026-01-02T12:00:00Z"
            }
        })!;
        var error = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, error.Result);
        return output;
    }
}
