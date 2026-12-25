using SecCheck.Rules;
using SecCheck.Rules.Dependencies;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class UnsupportedFrameworkRuleTests : IDisposable
{
    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Version_without_support_is_found_on_its_line()
    {
        var finding = Assert.Single(Scan("net9.0").Findings);

        Assert.Equal((Severity.Medium, 3, "net9.0"), (finding.Severity, finding.Line, finding.Subject));
        Assert.Contains("since 2026-11-10. .NET 10.0 has them until 2028-11-14", finding.Message);
    }

    [Theory]
    [InlineData("net10.0")]
    [InlineData("net10.0-windows")]
    [InlineData("netstandard2.0")]
    public void Supported_version_is_not_reported(string framework)
    {
        var result = Scan(framework);

        Assert.Empty(result.Findings);
        Assert.Empty(result.Gaps);
    }

    [Theory]
    [InlineData("net8.0")] // Not in the saved list.
    [InlineData("net48")]
    [InlineData("v4.7.2")]
    public void Unknown_version_is_a_limit(string framework)
    {
        var result = Scan(framework);

        Assert.Empty(result.Findings);
        Assert.Contains(framework, Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Each_target_of_a_project_is_judged() =>
        Assert.Equal(["net9.0", "netcoreapp3.1"], Scan("net10.0; net9.0;netcoreapp3.1").Findings.Select(f => f.Subject).Order());

    [Theory]
    [InlineData(10, 0)]
    [InlineData(11, 1)]
    public void The_last_day_of_support_still_counts(int day, int expected) =>
        Assert.Equal(expected, Scan("net9.0", new DateTime(2026, 11, day)).Findings.Count);

    [Fact]
    public void Test_project_is_low()
    {
        _folder.With("T/T.csproj", TestFolder.TestProject.Replace(
            "<ItemGroup>", "<PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup><ItemGroup>"));

        Assert.Equal(Severity.Low, Assert.Single(Scan().Findings).Severity);
    }

    [Fact]
    public void Version_that_is_set_elsewhere_comes_from_the_restored_file()
    {
        _folder.With("App/App.csproj", TestFolder.WebProject);
        Assert.Contains("dotnet restore", Assert.Single(Scan().Gaps).Message);

        _folder.With("App/obj/project.assets.json", """{ "targets": {}, "project": { "frameworks": { "net9.0": {} } } }""");
        Assert.Equal("net9.0", Assert.Single(Scan().Findings).Subject);
    }

    private ScanResult Scan(string framework, DateTime? today = null)
    {
        _folder.With("App/App.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup>
                <TargetFramework>{framework}</TargetFramework>
              </PropertyGroup>
            </Project>
            """);
        return Scan(today);
    }

    private ScanResult Scan(DateTime? today = null) =>
        _folder.Scan(new UnsupportedFrameworkRule(new SavedData(), new FixedTime(today ?? new DateTime(2026, 12, 25))));

    private sealed class FixedTime(DateTime today) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(today, TimeSpan.Zero);
    }
}
