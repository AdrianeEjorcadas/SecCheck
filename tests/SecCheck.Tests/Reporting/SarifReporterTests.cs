using System.Text.Json;
using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Reporting;

public sealed class SarifReporterTests
{
    [Theory]
    [InlineData(Severity.Critical, "error")]
    [InlineData(Severity.High, "error")]
    [InlineData(Severity.Medium, "warning")]
    [InlineData(Severity.Low, "note")]
    public void Level_follows_the_severity_of_the_finding(Severity severity, string expected)
    {
        var result = OnlyResult(SampleResult.With(SampleResult.Finding(severity: severity)));

        Assert.Equal(expected, result.GetProperty("level").GetString());
        Assert.Equal("TEST001", result.GetProperty("ruleId").GetString());
    }

    [Fact]
    public void Path_is_a_relative_uri()
    {
        var (uri, line) = Location(SampleResult.With(SampleResult.Finding("My App/C#/é.cs")));

        Assert.Equal(("My%20App/C%23/%C3%A9.cs", 3), (uri, line));
    }

    [Fact]
    public void A_finding_about_a_whole_file_is_on_its_first_line() =>
        Assert.Equal((".env", 1), Location(SampleResult.With(SampleResult.Finding(".env", line: null))));

    [Fact]
    public void Paths_start_at_the_repository_when_a_subfolder_is_scanned()
    {
        using var folder = new TestFolder().With("src/App/appsettings.json", """{ "Password": "s3cret" }""").WithGit();

        var result = Scanner.Scan(Path.Combine(folder.Root, "src", "App"), [.. RuleSet.All]);

        Assert.Equal("appsettings.json", Assert.Single(result.Findings).File.RelativePath);
        Assert.Equal("src/App/appsettings.json", Location(result).Uri);
    }

    [Fact]
    public void Routes_do_not_become_placeholders_or_links()
    {
        var message = OnlyResult(SampleResult.With(
                SampleResult.Finding(message: "GET \"{id:guid}\" [Authorize] [here](https://example.com)")))
            .GetProperty("message").GetProperty("text").GetString();

        Assert.Equal("GET \"{{id:guid}}\" [Authorize] [here] (https://example.com)", message);
    }

    [Fact]
    public void Ignored_findings_are_left_out()
    {
        var finding = SampleResult.Finding();
        var run = Run(SampleResult.With() with { Ignored = [new IgnoredFinding(finding, "Fine")] });

        Assert.Equal(0, run.GetProperty("results").GetArrayLength());
    }

    [Fact]
    public void An_incomplete_scan_is_marked_as_failed()
    {
        var run = Run(SampleResult.With() with { Gaps = [new Gap("Rule X stopped", IsFailure: true)] });

        var invocation = run.GetProperty("invocations")[0];
        Assert.False(invocation.GetProperty("executionSuccessful").GetBoolean());
        Assert.Equal("error", invocation.GetProperty("toolExecutionNotifications")[0].GetProperty("level").GetString());
    }

    [Fact]
    public void Every_rule_is_described_and_the_local_folder_is_not_mentioned()
    {
        var result = SampleResult.With(SampleResult.Finding());
        var rules = Run(result).GetProperty("tool").GetProperty("driver").GetProperty("rules");

        Assert.Equal(RuleSet.All.Select(r => r.Info.Id), rules.EnumerateArray().Select(r => r.GetProperty("id").GetString()));
        Assert.DoesNotContain(JsonEncodedText.Encode(result.Root).ToString(), Write(result));
    }

    private static (string? Uri, int Line) Location(ScanResult result)
    {
        var location = OnlyResult(result).GetProperty("locations")[0].GetProperty("physicalLocation");
        return (location.GetProperty("artifactLocation").GetProperty("uri").GetString(),
            location.GetProperty("region").GetProperty("startLine").GetInt32());
    }

    private static JsonElement OnlyResult(ScanResult result) =>
        Assert.Single(Run(result).GetProperty("results").EnumerateArray());

    private static JsonElement Run(ScanResult result)
    {
        using var json = JsonDocument.Parse(Write(result));
        return json.RootElement.GetProperty("runs")[0].Clone();
    }

    private static string Write(ScanResult result)
    {
        var writer = new StringWriter();
        new SarifReporter().Write(result, writer);
        return writer.ToString();
    }
}
