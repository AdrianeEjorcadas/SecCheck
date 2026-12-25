using SecCheck.Rules.Secrets;
using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class ScanContextTests : IDisposable
{
    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Build_output_and_packages_are_skipped()
    {
        _folder.With("a.cs", "").With("bin/b.cs", "").With("web/node_modules/x/c.ts", "");

        Assert.Equal(["a.cs"], Context().Files.Select(f => f.RelativePath));
    }

    [Fact]
    public void Env_files_are_kept_apart_and_cannot_be_read()
    {
        _folder.With(".env", "").With("web/.env.production", "").With("web/prod.env", "").With(".env.example", "");

        var context = Context();

        Assert.Equal([".env", "web/.env.production", "web/prod.env"], context.EnvFiles.Select(f => f.RelativePath));
        Assert.Equal([".env.example"], context.Files.Select(f => f.RelativePath));
        Assert.All(context.EnvFiles, file => Assert.Throws<InvalidOperationException>(() => context.ReadText(file)));
    }

    [Theory]
    [InlineData(".env", true)]
    [InlineData(".env.production", true)]
    [InlineData(".env.example.local", true)]
    [InlineData("prod.env", true)]
    [InlineData("docker.PROD.ENV", true)]
    [InlineData("samples.env", true)]
    [InlineData(".envrc", true)]
    [InlineData(".env.example", false)]
    [InlineData("example.env", false)]
    [InlineData("prod.Sample.env", false)]
    [InlineData("prod.env.template", false)]
    [InlineData("app.env.ts", false)]
    [InlineData("vite-env.d.ts", false)]
    [InlineData("env", false)]
    public void Env_file_is_known_by_its_name(string name, bool expected) =>
        Assert.Equal(expected, FileCollector.IsEnvFile(name));

    [LinkFact]
    public void Link_to_a_file_is_not_followed_but_noted()
    {
        using var outside = new TestFolder().With("secret.json", """{ "Password": "s3cret" }""");
        _folder.With("a/.env", """{ "Password": "s3cret" }""")
            .WithLink("a/appsettings.json", ".env")
            .WithLink("b/appsettings.json", Path.Combine(outside.Root, "secret.json"))
            .WithLink("c/appsettings.json", "no-such-file");

        var result = _folder.Scan(new AppSettingsSecretRule());

        Assert.Empty(result.Findings);
        foreach (var folder in (string[])["a", "b", "c"])
            Assert.Contains(new Gap($"{folder}/appsettings.json is a link to another file and was skipped", false), result.Gaps);
    }

    [LinkFact]
    public void Link_named_env_is_still_an_env_file()
    {
        _folder.With("secrets.txt", "").WithLink(".env", "secrets.txt");

        Assert.Equal([".env"], Context().EnvFiles.Select(f => f.RelativePath));
    }

    [Fact]
    public void Link_to_a_folder_is_not_followed_but_noted()
    {
        using var outside = new TestFolder().With("a.cs", "");
        _folder.With("web/b.cs", "").WithLinkedFolder("web/shared", outside.Root).WithLinkedFolder("node_modules", outside.Root);

        var context = Context();

        Assert.Equal(["web/b.cs"], context.Files.Select(f => f.RelativePath));
        Assert.Equal([new Gap("The folder web/shared is a link to another folder and was skipped", false)], context.Gaps);
    }

    [Fact]
    public void The_scanned_folder_itself_can_be_a_link()
    {
        using var project = new TestFolder().With("a.cs", "");
        _folder.WithLinkedFolder("project", project.Root);

        var context = new ScanContext(Path.Combine(_folder.Root, "project"));

        Assert.Equal(["a.cs"], context.Files.Select(f => f.RelativePath));
        Assert.Empty(context.Gaps);
    }

    [Theory]
    [InlineData("class A\n{\n#if DEBUG\n int a;\n#endif\n}", 4)]
    [InlineData("#if NET48\nclass A { }\n#endif", 2)] // The whole file.
    [InlineData("#if !DEBUG\nclass A { }\n#else\nclass B { }\n#endif", 4)]
    [InlineData("#if A\n#if B\nclass C { }\n#endif\n#endif\n#if D\nclass E { }\n#endif", 3)] // One note for a file.
    public void Code_that_an_if_directive_leaves_out_is_noted(string code, int line)
    {
        _folder.With("a.cs", code);

        Assert.Equal(
            [new Gap($"a.cs: code that #if leaves out was not checked, starting at line {line}", false)], Context().Gaps);
    }

    [Theory]
    [InlineData("#if !DEBUG\nclass A { }\n#endif")]
    [InlineData("#define A\n#if A\nclass B { }\n#endif")]
    [InlineData("#if DEBUG\n\n#endif\nclass A { }")]
    [InlineData("#region A\nclass A { }\n#endregion")]
    [InlineData("// #if DEBUG\nclass A { string b = \"#if DEBUG\"; }")]
    public void File_without_left_out_code_has_no_note(string code)
    {
        _folder.With("a.cs", code);

        Assert.Empty(Context().Gaps);
    }

    [Fact]
    public void Git_status_is_known_per_file()
    {
        _folder.With(".gitignore", "ignored.txt").With("tracked.txt", "").With("ignored.txt", "").With("new.txt", "")
            .WithGit("tracked.txt");

        var context = Context();

        Assert.Equal(GitStatus.Tracked, StatusOf(context, "tracked.txt"));
        Assert.Equal(GitStatus.Ignored, StatusOf(context, "ignored.txt"));
        Assert.Equal(GitStatus.Untracked, StatusOf(context, "new.txt"));
    }

    [Fact]
    public void A_repository_inside_the_scanned_folder_is_found()
    {
        using var inner = new TestFolder();
        _folder.With("outside.txt", "");
        inner.With("tracked.txt", "").WithGit("tracked.txt");
        Directory.Move(inner.Root, Path.Combine(_folder.Root, "inner"));
        Directory.CreateDirectory(inner.Root); // Dispose expects it.

        var context = Context();

        Assert.Equal(GitStatus.NoRepository, StatusOf(context, "outside.txt"));
        Assert.Equal(GitStatus.Tracked, StatusOf(context, "inner/tracked.txt"));
    }

    [Fact]
    public void A_file_belongs_to_the_innermost_project()
    {
        _folder.With("App.csproj", TestFolder.WebProject)
            .With("App.Tests/App.Tests.csproj", TestFolder.TestProject)
            .With("Program.cs", "")
            .With("App.Tests/Tests.cs", "");

        var files = Context().CSharpFiles.ToDictionary(f => f.File.Name);

        Assert.True(files["Tests.cs"].IsTestCode);
        Assert.False(files["Program.cs"].IsTestCode);
        Assert.True(files["Program.cs"].Project!.IsWeb);
    }

    private ScanContext Context() => new(_folder.Root);

    private static GitStatus StatusOf(ScanContext context, string path) =>
        context.Git.StatusOf(context.Files.Single(f => f.RelativePath == path));
}
