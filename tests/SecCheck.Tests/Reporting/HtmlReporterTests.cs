using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Reporting;

public sealed class HtmlReporterTests
{
    private const string Hostile = "<img src=x onerror=alert(1)>\"'&";

    [Fact]
    public void Text_from_the_project_is_never_markup()
    {
        var finding = SampleResult.Finding(Hostile, Hostile, Hostile);
        var html = Write(SampleResult.With(finding) with
        {
            Root = Hostile,
            Ignored = [new IgnoredFinding(finding, Hostile)],
            Gaps = [new Gap(Hostile, IsFailure: true), new Gap(Hostile, IsFailure: false)]
        });

        Assert.DoesNotContain("<img", html);
        // Title, heading and folder; the finding's subject, message and file; the ignored one's subject, reason and
        // file; and two gaps.
        Assert.Equal(11, html.Split("&lt;img src=x onerror=alert(1)&gt;&quot;&#39;&amp;").Length - 1);
    }

    [Fact]
    public void Nothing_can_run_or_load()
    {
        var html = Write(SampleResult.With(SampleResult.Finding()));

        Assert.Contains("default-src 'none'", html);
        Assert.DoesNotContain("<script", html);
        Assert.DoesNotContain("http://", html);
        Assert.DoesNotContain("https://", html);
    }

    [Fact]
    public void Findings_have_their_place_and_advice()
    {
        var html = Write(SampleResult.With(SampleResult.Finding(), SampleResult.Finding(".env", ".env", line: null)));

        Assert.Contains("App/C.cs:3<", html);
        Assert.Contains(".env<", html);
        Assert.Contains("Test why", html);
        Assert.Contains("Test fix", html);
        Assert.Contains("2025-01-31 09:30 +08:00", html);
    }

    [Fact]
    public void An_empty_result_does_not_claim_that_the_app_is_secure()
    {
        var html = Write(SampleResult.With());

        Assert.Contains("does not prove", html);
        Assert.Contains("Git history", html);
        Assert.DoesNotContain("incomplete.", html);
    }

    [Fact]
    public void An_incomplete_scan_says_so_before_the_findings()
    {
        var html = Write(SampleResult.With(SampleResult.Finding()) with { Gaps = [new Gap("Rule X stopped", true)] });

        Assert.InRange(html.IndexOf("Rule X stopped", StringComparison.Ordinal), 0, html.IndexOf("C.Get", StringComparison.Ordinal));
    }

    private static string Write(ScanResult result)
    {
        var writer = new StringWriter();
        new HtmlReporter(new DateTimeOffset(2025, 1, 31, 9, 30, 0, TimeSpan.FromHours(8))).Write(result, writer);
        return writer.ToString();
    }
}
