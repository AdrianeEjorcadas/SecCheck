using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class ScannerTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData(Severity.High, Severity.High, 1)]
    [InlineData(Severity.Critical, Severity.High, 1)]
    [InlineData(Severity.Medium, Severity.High, 0)]
    [InlineData(Severity.Critical, null, 0)]
    public void Exit_code_follows_the_threshold(Severity found, Severity? failOn, int expected) =>
        Assert.Equal(expected, _folder.Scan(new FakeRule(found)).ExitCode(failOn));

    [Fact]
    public void A_crashing_rule_makes_the_scan_incomplete_but_keeps_other_findings()
    {
        var result = _folder.Scan(new CrashingRule(), new FakeRule(Severity.Low));

        Assert.Single(result.Findings);
        Assert.False(result.IsComplete);
        Assert.Equal(2, result.ExitCode(null));
        Assert.DoesNotContain(result.Gaps, g => g.Message.Contains("scanned text"));
    }

    [Fact]
    public void A_broken_project_file_makes_the_scan_incomplete()
    {
        _folder.With("Broken/Broken.csproj", "<Project");

        Assert.Equal(2, _folder.Scan().ExitCode(Severity.High));
    }

    [Fact]
    public void An_Angular_app_is_named_as_not_checked()
    {
        _folder.With("web/angular.json", "{}");

        var result = _folder.Scan();

        Assert.Contains(result.Gaps, g => g.Message.StartsWith("web/angular.json"));
        Assert.True(result.IsComplete);
    }

    private sealed class FakeRule(Severity severity) : IRule
    {
        public RuleInfo Info { get; } = new("FAKE", "Fake", "Why", "Fix");

        public IEnumerable<Finding> Check(ScanContext context) =>
            [new Finding(Info, severity, context.Files[0], 1, "subject", "Found")];
    }

    private sealed class CrashingRule : IRule
    {
        public RuleInfo Info { get; } = new("CRASH", "Crash", "Why", "Fix");

        public IEnumerable<Finding> Check(ScanContext context) =>
            throw new InvalidOperationException("scanned text");
    }
}
