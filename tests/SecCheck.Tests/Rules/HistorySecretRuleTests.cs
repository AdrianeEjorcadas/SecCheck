using SecCheck.Rules;
using SecCheck.Rules.Secrets;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class HistorySecretRuleTests : IDisposable
{
    private const string Settings = "App/appsettings.json";

    private static readonly string Token = "ghp_" + new string('1', 36);

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject).WithGit();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Deleted_secret_is_found_with_its_commit()
    {
        var commit = _folder.With(Settings, Json("0ld-s3cret")).Commit();
        _folder.With(Settings, "{}").Commit();

        var finding = Assert.Single(Scan().Findings);

        Assert.Equal((Severity.High, $"Jwt:Key in {commit}", Settings), (finding.Severity, finding.Subject, finding.File.RelativePath));
        Assert.Null(finding.Line);
        Assert.Equal(
            $"\"Jwt:Key\" has a real value in an old version of this file. Commit {commit} added it on 2026-01-02, and it was not pushed yet",
            finding.Message);
    }

    [Fact]
    public void Pushed_secret_is_critical()
    {
        _folder.With(Settings, Json("0ld-s3cret")).Commit();
        _folder.Git("update-ref", "refs/remotes/origin/main", "HEAD");
        _folder.With(Settings, Json("s3cond-s3cret")).Commit();
        _folder.With(Settings, "{}").Commit();

        var findings = Scan().Findings;

        Assert.Equal([Severity.Critical, Severity.High], findings.Select(f => f.Severity));
        Assert.EndsWith("and it was pushed", findings[0].Message);
    }

    [Fact]
    public void Secret_that_is_still_there_is_left_to_the_other_rules()
    {
        _folder.With(Settings, Json("s3cret-1")).Commit();
        _folder.With("Other/appsettings.json", Json("s3cret-1")).With(Settings, "{}").Commit();

        Assert.Empty(Scan().Findings);
    }

    [Theory]
    [InlineData("App/Code.cs", """class C { string dbPassword = "s3cret-1"; }""")]
    [InlineData("web/a.ts", "const apiKey = 's3cret-1';")]
    public void Secret_that_is_still_in_code_is_left_to_the_other_rules(string path, string code)
    {
        _folder.With(path, code).With(Settings, Json("0ld-s3cret")).Commit();
        _folder.With(path, code + "\n").With(Settings, "{}").Commit();

        Assert.StartsWith("Jwt:Key in ", Assert.Single(Scan().Findings).Subject);
    }

    [Fact]
    public void Each_value_is_reported_once_from_its_first_commit()
    {
        var first = _folder.With(Settings, Json("s3cret-1")).Commit();
        _folder.With(Settings, Json("s3cret-1") + "\n").With("Copy/appsettings.json", Json("s3cret-1")).Commit();
        var second = _folder.With(Settings, Json("s3cret-2")).Commit();
        Directory.Delete(Path.Combine(_folder.Root, "Copy"), recursive: true);
        _folder.With(Settings, "{}").Commit();

        Assert.Equal([$"Jwt:Key in {first}", $"Jwt:Key in {second}"], Scan().Findings.Select(f => f.Subject));
    }

    [Fact]
    public void Same_password_in_a_changed_connection_string_is_still_there()
    {
        _folder.With(Settings, """{ "Db": "Host=old;Password=s3cret-1" }""").Commit();
        _folder.With(Settings, """{ "Db": "Host=new;Password=s3cret-1" }""").Commit();

        Assert.Empty(Scan().Findings);
    }

    [Fact]
    public void Every_kind_of_file_is_checked()
    {
        _folder.With("notes.md", "ghp_" + new string('1', 36))
            .With("App/Code.cs", """class C { string dbPassword = "s3cret-1"; string mail = "Host=x;Password=s3cret-2"; }""")
            .With("web/a.ts", "const apiKey = 's3cret-3';")
            .With("web/a.spec.ts", "const apiKey = 's3cret-4';").Commit();
        foreach (var file in (string[])["notes.md", "App/Code.cs", "web/a.ts", "web/a.spec.ts"])
            File.Delete(Path.Combine(_folder.Root, file));
        _folder.Commit();

        Assert.Equal(
            ["GitHub token", "apiKey", "connection string", "dbPassword"],
            Scan().Findings.Select(f => f.Subject[..f.Subject.IndexOf(" in ")]).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("Tests/Tests.csproj", TestFolder.TestProject, "Tests/A.cs", Severity.Low)]
    [InlineData("readme.md", "", "Old.Tests/A.cs", Severity.Low)] // Its project is gone.
    [InlineData("readme.md", "", "Old/A.cs", Severity.High)]
    public void Secret_in_test_code_is_low(string otherPath, string otherText, string path, Severity expected)
    {
        _folder.With(otherPath, otherText).With(path, """class C { string password = "s3cret-1"; }""").Commit();
        _folder.With(path, "").Commit();

        Assert.Equal(expected, Assert.Single(Scan().Findings).Severity);
    }

    [Fact]
    public void Other_branches_the_stash_and_merges_are_checked()
    {
        _folder.Commit();
        _folder.Git("branch", "-M", "main");
        _folder.Git("switch", "-q", "-c", "side");
        _folder.With(Settings, Json("s3cret-side")).Commit();
        _folder.Git("switch", "-q", "main");
        _folder.With("App/appsettings.Stash.json", Json("s3cret-stash"));
        _folder.Git("add", "-A");
        _folder.Git("stash", "-q");

        // A secret that is in neither branch, but was typed in while merging.
        _folder.Git("switch", "-q", "-c", "other");
        _folder.With("b.txt", "").Commit();
        _folder.Git("switch", "-q", "main");
        _folder.With("c.txt", "").Commit();
        _folder.Git("merge", "-q", "--no-commit", "--no-ff", "other");
        _folder.With("App/appsettings.Merge.json", Json("s3cret-merge")).Commit();
        File.Delete(Path.Combine(_folder.Root, "App/appsettings.Merge.json"));
        _folder.Commit();

        Assert.Equal(
            ["App/appsettings.Merge.json", "App/appsettings.Stash.json", Settings],
            Scan().Findings.Select(f => f.File.RelativePath).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(".env")]
    [InlineData("prod.env")]
    public void Deleted_env_file_is_found_by_its_name(string name)
    {
        _folder.With($"App/{name}", Token).With("App/.env.example", "KEY=").Commit();
        File.Delete(Path.Combine(_folder.Root, "App", name));
        var second = _folder.With("App/.env.example", "").Commit();

        var finding = Assert.Single(Scan().Findings);

        Assert.StartsWith($"{name} in ", finding.Subject);
        Assert.DoesNotContain(second, finding.Subject);
        Assert.StartsWith("This file was in git, and its contents were not read.", finding.Message);
    }

    [Fact]
    public void Env_file_that_git_still_tracks_is_left_to_SEC004()
    {
        _folder.With(".env", "A=1").Commit();

        Assert.Empty(Scan().Findings);

        _folder.Git("rm", "-q", "--cached", ".env");
        _folder.With(".gitignore", ".env").Commit();
        Assert.Single(Scan().Findings);
    }

    [Fact]
    public void Only_the_scanned_folder_counts_and_skipped_folders_do_not()
    {
        _folder.With(Settings, Json("s3cret-1")).With("Apple/appsettings.json", Json("s3cret-2"))
            .With("App/dist/appsettings.json", Json("s3cret-3")).Commit();
        _folder.With(Settings, "{}").With("Apple/appsettings.json", "{}").With("App/dist/appsettings.json", "{}").Commit();

        var result = Scanner.Scan(Path.Combine(_folder.Root, "App"), [new HistorySecretRule()]);

        Assert.Equal("appsettings.json", Assert.Single(result.Findings).File.RelativePath);
    }

    [Fact]
    public void Repository_inside_the_folder_is_checked_too()
    {
        using var outer = new TestFolder();
        outer.With("app/App.csproj", TestFolder.WebProject).With("app/appsettings.json", Json("s3cret-1"));
        outer.Git("init", "-q", "app");
        outer.Commit("app");
        outer.With("app/appsettings.json", "{}").Commit("app");

        Assert.Equal("app/appsettings.json", Assert.Single(outer.Scan(new HistorySecretRule()).Findings).File.RelativePath);
    }

    [Fact]
    public void Ignored_finding_does_not_hide_a_new_leak()
    {
        var first = _folder.With(Settings, Json("s3cret-1")).Commit();
        _folder.With("seccheck.json", $$"""
            { "ignore": [{ "rule": "SEC005", "file": "{{Settings}}", "subject": "Jwt:Key in {{first}}", "reason": "Changed" }] }
            """);
        var second = _folder.With(Settings, Json("s3cret-2")).Commit();
        _folder.With(Settings, "{}").Commit();

        var result = Scan();

        Assert.Single(result.Ignored);
        Assert.Equal($"Jwt:Key in {second}", Assert.Single(result.Findings).Subject);
    }

    [Fact]
    public void Broken_and_large_old_versions_are_a_limit()
    {
        _folder.With(Settings, "{ \"Jwt\": ").With("big.json", new string(' ', 6 * 1024 * 1024)).With("z.md", "ghp_" + new string('1', 36)).Commit();
        _folder.With(Settings, "{}").With("big.json", "").With("z.md", "").Commit();

        var result = Scan();

        Assert.StartsWith("GitHub token", Assert.Single(result.Findings).Subject); // It comes after the large file.
        Assert.StartsWith("2 old versions of files", Assert.Single(result.Gaps).Message);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public void Token_in_an_old_version_that_cannot_be_parsed_is_kept()
    {
        _folder.With("web/a.ts", $"const a = '{Token}';\nconst b = 'no end").Commit();
        _folder.With("web/a.ts", "").Commit();

        var result = Scan();

        Assert.StartsWith("GitHub token in ", Assert.Single(result.Findings).Subject);
        Assert.Equal(
            $"1 old version of a file in the git history of {Path.GetFileName(_folder.Root)} could not be read completely: web/a.ts",
            Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Token_in_a_current_file_that_cannot_be_parsed_is_not_deleted()
    {
        _folder.With("web/a.ts", $"const a = '{Token}';").Commit();
        _folder.With("web/a.ts", $"const a = '{Token}';\nconst b = 'no end");

        Assert.Empty(Scan().Findings);
    }

    [Fact]
    public void Strange_text_in_settings_does_not_stop_the_history_check()
    {
        _folder.With(Settings, """{ "Password": "s3cret-1", "Text": "\ud800" }""").Commit();
        _folder.With(Settings, """{ "Text": "\ud800" }""").Commit();

        var result = Scan();

        Assert.StartsWith("Password in ", Assert.Single(result.Findings).Subject);
        Assert.Empty(result.Gaps);
    }

    [Fact]
    public void Only_some_of_many_unread_files_are_named()
    {
        foreach (var name in "gfedcba")
            _folder.With($"{name}.ts", $"// {name}\nconst b = 'no end");
        _folder.Commit();
        foreach (var name in "gfedcba")
            _folder.With($"{name}.ts", "");

        Assert.EndsWith("completely: a.ts, b.ts, c.ts, d.ts, e.ts and 2 more", Assert.Single(Scan().Gaps).Message);
    }

    [Fact]
    public void Shallow_copy_is_a_limit()
    {
        _folder.With(Settings, Json("s3cret-1")).Commit();
        _folder.With(Settings, "{}").Commit();
        using var copy = new TestFolder();
        copy.Git("clone", "-q", "--depth", "1", new Uri(_folder.Root).AbsoluteUri, "copy");

        var result = copy.Scan(new HistorySecretRule());

        Assert.Empty(result.Findings);
        Assert.Contains("only a part of the git history", Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Settings_of_the_repository_cannot_start_a_program()
    {
        // In a partial clone, git downloads a missing file, and starts what core.sshCommand says for that.
        _folder.With(Settings, Json("s3cret-1")).Commit();
        _folder.With(Settings, "{}").Commit();
        var id = _folder.Git("rev-parse", $"HEAD~1:{Settings}").Trim();
        var stored = Path.Combine(_folder.Root, ".git", "objects", id[..2], id[2..]);
        File.SetAttributes(stored, FileAttributes.Normal);
        File.Delete(stored);
        foreach (var (key, value) in ((string, string)[])
                 [
                     ("core.repositoryformatversion", "1"), ("extensions.partialClone", "origin"),
                     ("remote.origin.url", "ssh://localhost/x"), ("remote.origin.promisor", "true"),
                     ("core.sshCommand", "echo x > planted; false"), ("core.fsmonitor", "echo x > planted; false"),
                     ("gpg.program", "planted-gpg"), ("log.showSignature", "true")
                 ])
            _folder.Git("config", key, value);

        var result = Scan();

        Assert.False(File.Exists(Path.Combine(_folder.Root, "planted")));
        Assert.Empty(result.Findings);
        Assert.StartsWith("1 old version of a file", Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Repository_without_commits_and_folder_without_git_are_fine()
    {
        using var plain = new TestFolder().With("App.csproj", TestFolder.WebProject);

        foreach (var result in (ScanResult[])[Scan(), plain.Scan(new HistorySecretRule())])
        {
            Assert.Empty(result.Findings);
            Assert.Empty(result.Gaps);
        }
    }

    [Fact]
    public void Broken_repository_makes_the_scan_incomplete()
    {
        _folder.With(".git/HEAD", "nonsense");

        Assert.False(Scan().IsComplete);
    }

    [Fact]
    public void Two_private_keys_are_two_secrets()
    {
        const string Start = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        string Key(string end) => $"-----BEGIN PRIVATE KEY-----\n{Start}\n{end}\n-----" + "END PRIVATE KEY-----";
        _folder.With("a.pem", Key("AAAA")).Commit();
        _folder.With("a.pem", Key("BBBB")).Commit();

        Assert.StartsWith("private key", Assert.Single(Scan().Findings).Subject);
    }

    private static string Json(string key) => $$"""{ "Jwt": { "Key": "{{key}}" } }""";

    private ScanResult Scan() => _folder.Scan(new HistorySecretRule());
}
