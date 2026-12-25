using SecCheck.Rules;
using SecCheck.Rules.Auth;
using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class IgnoreFileTests : IDisposable
{
    private const string Entry =
        """{ "rule": "AUTH001", "file": "App/C.cs", "subject": "CarsController.Get", "reason": "Public price list" }""";

    private readonly TestFolder _folder = new TestFolder()
        .With("App/App.csproj", TestFolder.WebProject)
        .With("App/C.cs", """
            public class CarsController : ControllerBase
            {
                [HttpGet] public IActionResult Get() => Ok();
                [HttpDelete] public IActionResult Delete() => Ok();
            }
            """);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Only_the_named_finding_is_ignored_and_it_stays_visible()
    {
        var result = Scan(Ignore(Entry));

        Assert.Equal("CarsController.Delete", Assert.Single(result.Findings).Subject);
        var ignored = Assert.Single(result.Ignored);
        Assert.Equal(("CarsController.Get", "Public price list"), (ignored.Finding.Subject, ignored.Reason));
        Assert.Equal(1, result.ExitCode(Severity.High));
    }

    [Fact]
    public void Ignored_findings_do_not_decide_the_exit_code() =>
        Assert.Equal(0, Scan(Ignore(Entry, Entry.Replace(".Get", ".Delete"))).ExitCode(Severity.Low));

    [Fact]
    public void An_entry_still_matches_when_lines_move()
    {
        _folder.With("App/C.cs", "\n\n\npublic class CarsController : ControllerBase { [HttpGet] public void Get() { } }");

        Assert.Empty(Scan(Ignore(Entry)).Findings);
    }

    [Fact]
    public void Windows_paths_comments_and_trailing_commas_are_accepted() =>
        Assert.Single(Scan($$"""
            {
              // Reviewed in December.
              "ignore": [ {{Entry.Replace("App/C.cs", @"App\\C.cs")}}, ],
            }
            """).Ignored);

    [Theory]
    [InlineData("AUTH001", "AUTH002")]
    [InlineData("App/C.cs", "App/Other.cs")]
    [InlineData("CarsController.Get", "CarsController.Post")]
    public void An_entry_that_matches_nothing_is_reported(string part, string other)
    {
        var result = Scan(Ignore(Entry.Replace(part, other)));

        Assert.Equal(2, result.Findings.Count);
        Assert.Contains(result.Gaps, g => g.Message.Contains("matches nothing") && g.Message.Contains(other));
        Assert.True(result.IsComplete);
    }

    [Theory]
    [InlineData("\"reason\": \"Public price list\"", "\"reason\": \" \"", "entry 1 has no reason")]
    [InlineData(", \"reason\": \"Public price list\"", "", "entry 1 has no reason")]
    [InlineData(", \"subject\": \"CarsController.Get\"", "", "entry 1 has no subject")]
    [InlineData("\"rule\"", "\"rules\"", "unknown field \"rules\"")]
    [InlineData("\"AUTH001\"", "1", "not valid at line 1")]
    public void One_wrong_entry_means_that_nothing_is_ignored(string part, string replacement, string problem)
    {
        var correct = Entry.Replace(".Get", ".Delete");

        AssertNotUsed(Ignore(Entry.Replace(part, replacement), correct), problem);
    }

    [Theory]
    [InlineData("", "not valid at line 1")]
    [InlineData("null", "no \"ignore\" list")]
    [InlineData("{ }", "no \"ignore\" list")]
    [InlineData("""{ "ignore": [ null ] }""", "entry 1 is empty")]
    [InlineData("""{ "ignore": [], "ignored": [] }""", "unknown field \"ignored\"")]
    [InlineData("""{ "ignore": [], "ignore": [] }""", "not valid at line 1")]
    public void A_wrong_file_makes_the_scan_incomplete(string json, string problem) => AssertNotUsed(json, problem);

    [Fact]
    public void A_repeated_entry_is_a_mistake() => AssertNotUsed(Ignore(Entry, Entry), "entry 2 repeats");

    [Fact]
    public void A_file_in_a_subfolder_is_not_used_but_mentioned()
    {
        var result = _folder.With("App/seccheck.json", Ignore(Entry)).Scan(new MissingAuthorizationRule());

        Assert.Equal(2, result.Findings.Count);
        Assert.Contains(result.Gaps, g => g.Message.StartsWith("App/seccheck.json was not used") && !g.IsFailure);
    }

    private void AssertNotUsed(string json, string problem)
    {
        var result = Scan(json);

        Assert.Equal(2, result.Findings.Count);
        Assert.Empty(result.Ignored);
        Assert.Contains(result.Gaps, g => g.IsFailure && g.Message.Contains(problem));
        Assert.Equal(2, result.ExitCode(null));
    }

    private static string Ignore(params string[] entries) => $$"""{ "ignore": [ {{string.Join(", ", entries)}} ] }""";

    private ScanResult Scan(string json) => _folder.With("seccheck.json", json).Scan(new MissingAuthorizationRule());
}
