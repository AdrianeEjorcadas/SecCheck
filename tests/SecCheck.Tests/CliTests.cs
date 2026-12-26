using System.CommandLine;
using System.Text.Json;
using SecCheck.Online;

namespace SecCheck.Tests;

public sealed class CliTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);
    private readonly StringWriter _output = new();
    private readonly StringWriter _error = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void A_clean_project_gives_0_and_says_what_was_not_checked()
    {
        Assert.Equal(0, Run(_folder.Root));
        Assert.Contains("does not prove", _output.ToString());
        Assert.Contains("Git history", _output.ToString());
    }

    [Fact]
    public void A_missing_folder_gives_2() => Assert.Equal(2, Run(Path.Combine(_folder.Root, "nope")));

    [Theory]
    [InlineData]
    [InlineData("--unknown")]
    [InlineData(".", "--fail-on", "sometimes")]
    public void Wrong_arguments_give_2(params string[] args) => Assert.Equal(2, Run(args));

    [Fact]
    public void A_folder_with_the_name_of_the_program_can_be_scanned()
    {
        var folder = Path.Combine(_folder.Root, RootCommand.ExecutableName);
        Directory.CreateDirectory(folder);

        Assert.Equal(0, Run(folder));
        Assert.Equal(0, Run(folder, "--fail-on", "low"));
    }

    [Fact]
    public void Findings_give_1_unless_the_threshold_is_higher()
    {
        _folder.With("App/appsettings.json", """{ "Password": "s3cret" }""");

        Assert.Equal(1, Run(_folder.Root));
        Assert.Equal(0, Run(_folder.Root, "--fail-on", "critical"));
        Assert.Equal(0, Run(_folder.Root, "--fail-on", "none"));
    }

    [Fact]
    public void No_report_contains_the_value_of_a_secret()
    {
        const string marker = "Zq7Leak";
        var token = "ghp_" + marker + new string('1', 32);
        _folder.With("App/appsettings.json", $$"""
                { "Jwt": { "Key": "{{marker}}-1" }, "Db": "Host=x;Password={{marker}}-2", "GitHub": "{{token}}" }
                """)
            .With("App/Code.cs", $$"""
                class C
                {
                    string password = "{{marker}}-3";
                    void M() { users.CreateAsync(admin, "{{marker}}-4"); Login("{{marker}}Password", "{{marker}}-5"); }
                    object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("{{marker}}-6"));
                    bool Is(string p) => Hash("{{marker}}Password") == "{{marker}}-10";
                    string[] weak = { "{{marker}}Password", "{{marker}}-11" };
                }
                """)
            .With("web/a.ts", $"const a = env.a || '{marker}Password' || '{marker}-12';")
            .With("App/appsettings.Broken.json", $$"""{ "Password": "{{marker}}-7", {{marker}}""")
            .With("App/.env", $"PASSWORD={marker}-8")
            .With("App/prod.env", $"PASSWORD={marker}-13")
            .WithGit("App/.env", "App/prod.env")
            .With("App/appsettings.Old.json", $$"""{ "Password": "{{marker}}-9" }""");
        _folder.Commit();
        _folder.With("App/appsettings.Old.json", "{}");
        var json = Path.Combine(_folder.Root, "report.json");
        var html = Path.Combine(_folder.Root, "report.html");
        var sarif = Path.Combine(_folder.Root, "report.sarif");

        using var logs = new TestFolder();
        RunWithLog(logs.Root, _folder.Root, "--json", json, "--html", html, "--sarif", sarif);

        Assert.All(["SEC001", "SEC002", "SEC003", "SEC004", "SEC005"], id => Assert.Contains(id, _output.ToString()));
        Assert.DoesNotContain(marker, _output.ToString() + _error);
        Assert.DoesNotContain(marker, File.ReadAllText(json));
        Assert.DoesNotContain(marker, File.ReadAllText(html));
        Assert.DoesNotContain(marker, File.ReadAllText(sarif));
        var log = ReadLog(logs);
        Assert.Contains("appsettings.Broken.json is not valid JSON", log);
        Assert.DoesNotContain(marker, log);
    }

    [Fact]
    public void History_can_be_left_out()
    {
        _folder.With("App/appsettings.json", """{ "Password": "s3cret" }""").WithGit().Commit();
        _folder.With("App/appsettings.json", "{}").Commit();

        Assert.Equal(1, Run(_folder.Root));
        Assert.Equal(0, Run(_folder.Root, "--no-history"));
        Assert.Contains("because of --no-history", _output.ToString());
    }

    [Fact]
    public void Json_has_the_fields_that_scripts_need()
    {
        _folder.With("App/appsettings.json", "{\n\"Password\": \"s3cret\" }");
        var path = Path.Combine(_folder.Root, "report.json");

        Run(_folder.Root, "--json", path);

        using var json = JsonDocument.Parse(File.ReadAllText(path));
        var finding = json.RootElement.GetProperty("findings")[0];
        Assert.Equal(1, json.RootElement.GetProperty("schemaVersion").GetInt32());
        Assert.True(json.RootElement.GetProperty("isComplete").GetBoolean());
        Assert.Equal("SEC001", finding.GetProperty("ruleId").GetString());
        Assert.Equal("high", finding.GetProperty("severity").GetString());
        Assert.Equal("App/appsettings.json", finding.GetProperty("file").GetString());
        Assert.Equal(2, finding.GetProperty("line").GetInt32());
    }

    [Fact]
    public void Both_reports_show_what_was_ignored_and_why()
    {
        _folder.With("App/appsettings.json", """{ "Password": "s3cret" }""")
            .With("seccheck.json", """
                { "ignore": [ {
                    "rule": "SEC001", "file": "App/appsettings.json", "subject": "Password", "reason": "Local\u001b only"
                } ] }
                """);
        var path = Path.Combine(_folder.Root, "report.json");

        Assert.Equal(0, Run(_folder.Root, "--json", path));

        Assert.Contains("[HIGH] SEC001 App/appsettings.json:1  Password", _output.ToString());
        Assert.Contains("Reason: Local? only", _output.ToString()); // No control codes in the terminal.
        Assert.Contains("Ignored: 1.", _output.ToString());
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal(0, json.RootElement.GetProperty("findings").GetArrayLength());
        var ignored = json.RootElement.GetProperty("ignored")[0];
        Assert.Equal("Password", ignored.GetProperty("finding").GetProperty("subject").GetString());
        Assert.StartsWith("Local", ignored.GetProperty("reason").GetString());
    }

    [Fact]
    public void A_report_that_cannot_be_written_gives_2_but_the_others_are_written()
    {
        var html = Path.Combine(_folder.Root, "report.html");

        Assert.Equal(2, Run(
            _folder.Root, "--json", Path.Combine(_folder.Root, "missing", "report.json"), "--html", html));
        Assert.True(File.Exists(html));
    }

    [Fact]
    public void Nothing_connects_without_online()
    {
        _folder.With("web/package.json", """{ "dependencies": { "@angular/core": "^20.0.0" } }""");

        var code = Cli.Run([_folder.Root], _output, _error, useColour: false, () => throw new InvalidOperationException());

        Assert.Equal(0, code);
        foreach (var part in (string[])["NuGet packages", ".NET versions", "npm packages", "Angular versions"])
            Assert.Matches($"{part} were not checked .*Add --online", _output.ToString());
    }

    [Fact]
    public void Online_checks_packages_and_an_ignored_advisory_stays_visible()
    {
        _folder.With("App/App.csproj", """
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup>
              <ItemGroup><PackageReference Include="Bad.Package" Version="1.0.0" /></ItemGroup>
            </Project>
            """);

        Assert.Equal(1, RunOnline());
        Assert.DoesNotContain("Add --online", _output.ToString());

        _folder.With("seccheck.json", """
            { "ignore": [ {
                "rule": "PKG001", "file": "App/App.csproj", "subject": "Bad.Package GHSA-bad", "reason": "Not used"
            } ] }
            """);
        Assert.Equal(0, RunOnline());
        Assert.Contains("Reason: Not used", _output.ToString());

        int RunOnline() => Cli.Run([_folder.Root, "--online"], _output, _error, useColour: false, () => new SavedData());
    }

    [Fact]
    public void A_failed_download_gives_2()
    {
        _folder.With("web/package.json", """{ "dependencies": { "@angular/core": "^20.0.0" } }""")
            .With("web/package-lock.json", """{ "packages": { "node_modules/@angular/core": { "version": "20.0.0" } } }""");

        Assert.Equal(2, Cli.Run([_folder.Root, "--online"], _output, _error, useColour: false, () => new NoConnection()));
        foreach (var rule in (string[])["PKG001", "PKG002", "PKG003", "PKG004"])
            Assert.Contains($"[FAILED] {rule} did not run", _output.ToString());
    }

    [Fact]
    public void Progress_is_shown_during_the_scan_and_gone_before_the_report()
    {
        var terminal = new StringWriter(); // A terminal shows the output and the errors together.

        Cli.Run([_folder.Root, "--online"], terminal, terminal, useColour: false, () => new SlowData(), () => 80);

        var (progress, report) = (terminal.ToString().Split("SecCheck: ")[0], terminal.ToString().Split("SecCheck: ")[1]);
        Assert.Contains("\rChecking ", progress);
        Assert.EndsWith(" \r", progress);
        Assert.DoesNotContain("Checking ", report);
    }

    [Fact]
    public void Without_a_terminal_there_is_no_progress()
    {
        Cli.Run([_folder.Root, "--online"], _output, _error, useColour: false, () => new SlowData());

        Assert.StartsWith("SecCheck: ", _output.ToString());
        Assert.Equal("", _error.ToString());
    }

    [Fact]
    public void Every_run_keeps_a_log_outside_the_project()
    {
        using var logs = new TestFolder();
        var before = Directory.GetFiles(_folder.Root, "*", SearchOption.AllDirectories);

        Assert.Equal(0, RunWithLog(logs.Root, _folder.Root));

        var log = ReadLog(logs);
        Assert.Contains($"Project: {Path.GetFileName(_folder.Root)}, online: False, history: True, fail on: high", log);
        Assert.Contains("AUTH001 finished, findings: 0", log);
        Assert.EndsWith("Exit code: 0", log.TrimEnd());
        Assert.DoesNotContain(_folder.Root, log);
        Assert.Equal("", _error.ToString()); // Nothing went wrong, so nobody needs to know the path.
        Assert.Equal(before, Directory.GetFiles(_folder.Root, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void An_incomplete_scan_says_where_its_log_is()
    {
        using var logs = new TestFolder();
        _folder.With("App/Broken.csproj", "<Project");

        Assert.Equal(2, RunWithLog(logs.Root, _folder.Root));

        Assert.Contains($"The log of this run: {Assert.Single(Directory.GetFiles(logs.Root))}", _error.ToString());
    }

    [Fact]
    public void An_unexpected_error_is_in_the_log_without_its_message()
    {
        using var logs = new TestFolder();

        Assert.Throws<InvalidOperationException>(() => Cli.Run(
            [_folder.Root, "--online"], _output, _error, useColour: false,
            () => throw new InvalidOperationException("s3cret"), logFolder: logs.Root));

        Assert.Contains("Error: InvalidOperationException", ReadLog(logs));
        Assert.DoesNotContain("s3cret", ReadLog(logs));
        Assert.Contains("The log of this run: ", _error.ToString());
    }

    [Fact]
    public void A_report_that_cannot_be_written_is_in_the_log()
    {
        using var logs = new TestFolder();

        Assert.Equal(2, RunWithLog(logs.Root, _folder.Root, "--json", Path.Combine(_folder.Root, "missing", "report.json")));

        Assert.Contains("Error: DirectoryNotFoundException", ReadLog(logs));
    }

    [Fact]
    public void No_log_can_be_asked_for()
    {
        using var logs = new TestFolder();

        Assert.Equal(0, RunWithLog(logs.Root, _folder.Root, "--no-log"));

        Assert.Empty(Directory.GetFiles(logs.Root));
        Assert.Equal("", _error.ToString());
    }

    [Fact]
    public void A_log_that_cannot_be_written_only_gives_a_warning()
    {
        using var logs = new TestFolder().With("file", "");
        var noFolder = Path.Combine(logs.Root, "file");

        Assert.Equal(0, RunWithLog(noFolder, _folder.Root));

        Assert.Equal(
            $"Could not write a log in {noFolder}. This does not change the result.", _error.ToString().TrimEnd());
        Assert.Contains("No findings", _output.ToString());
    }

    private int Run(params string[] args) => Cli.Run(args, _output, _error, useColour: false);

    private int RunWithLog(string logFolder, params string[] args) =>
        Cli.Run(args, _output, _error, useColour: false, logFolder: logFolder);

    private static string ReadLog(TestFolder logs) => File.ReadAllText(Assert.Single(Directory.GetFiles(logs.Root)));

    /// <summary>Slow enough for the progress to appear.</summary>
    private sealed class SlowData : IOnlineData
    {
        public string Download(string address)
        {
            Thread.Sleep(500);
            throw new OnlineDataException($"Could not download {address}");
        }

        public string AuditNpm(string packageLock) => throw new OnlineDataException("npm is not installed");
    }
}
