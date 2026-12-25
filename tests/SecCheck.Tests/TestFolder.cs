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

    public string Root { get; } = Directory.CreateTempSubdirectory("seccheck-").FullName;

    public TestFolder With(string relativePath, string text)
    {
        var path = Path.Combine(Root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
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
        // Git marks its object files read-only, and Windows does not delete those.
        foreach (var file in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories))
            File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(Root, recursive: true);
    }

    private void Git(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("git", ["-C", Root, .. arguments])
        {
            RedirectStandardError = true
        })!;
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, error);
    }
}
