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
        _folder.With(".env", "").With("web/.env.production", "").With(".env.example", "");

        var context = Context();

        Assert.Equal([".env", "web/.env.production"], context.EnvFiles.Select(f => f.RelativePath));
        Assert.Equal([".env.example"], context.Files.Select(f => f.RelativePath));
        Assert.Throws<InvalidOperationException>(() => context.ReadText(context.EnvFiles[0]));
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
