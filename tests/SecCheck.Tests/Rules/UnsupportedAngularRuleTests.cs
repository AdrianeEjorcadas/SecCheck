using SecCheck.Rules;
using SecCheck.Rules.Dependencies;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class UnsupportedAngularRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Version_without_support_is_found_on_its_line()
    {
        var finding = Assert.Single(Scan("^20.1.0").Findings);

        Assert.Equal((Severity.Medium, 3, "Angular 20"), (finding.Severity, finding.Line, finding.Subject));
        Assert.EndsWith("since 2026-11-28. Angular 22 has them until 2028-06-30", finding.Message);
    }

    [Fact]
    public void Supported_version_is_not_reported()
    {
        var result = Scan("~21.2.0");

        Assert.Empty(result.Findings);
        Assert.Empty(result.Gaps);
    }

    [Fact]
    public void Installed_version_counts_more_than_the_allowed_range()
    {
        _folder.With("package-lock.json", """{ "packages": { "node_modules/@angular/core": { "version": "21.0.1" } } }""");

        Assert.Empty(Scan(">=20.0.0").Findings);
    }

    [Theory]
    [InlineData("latest")]
    [InlineData("^4.0.0")] // Not in the saved list.
    public void Unknown_version_is_a_limit(string range) =>
        Assert.Contains($"Angular {range} is not known", Assert.Single(Scan(range).Gaps).Message);

    [Theory]
    [InlineData(28, 0)]
    [InlineData(29, 1)]
    public void The_last_day_of_support_still_counts(int day, int expected) =>
        Assert.Equal(expected, Scan("20.0.0", new DateTime(2026, 11, day)).Findings.Count);

    [Fact]
    public void Strange_version_does_not_hide_another_project()
    {
        _folder.With("a/package.json", """{ "dependencies": { "@angular/core": "\ud800" } }""");

        var result = Scan("^20.1.0");

        Assert.Equal("package.json", Assert.Single(result.Findings).File.RelativePath);
        Assert.StartsWith("a/package.json: ", Assert.Single(result.Gaps).Message);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public void Project_without_Angular_downloads_nothing()
    {
        _folder.With("package.json", """{ "dependencies": { "react": "19.0.0" } }""");

        var result = _folder.Scan(new UnsupportedAngularRule(new NoConnection(), TimeProvider.System));

        Assert.Empty(result.Gaps);
    }

    private ScanResult Scan(string range, DateTime? today = null) => _folder
        .With("package.json", $$"""
            {
              "dependencies": {
                "@angular/core": "{{range}}"
              }
            }
            """)
        .Scan(new UnsupportedAngularRule(new SavedData(), new FixedTime(today ?? new DateTime(2026, 12, 25))));
}
