using System.Text.Json;
using SecCheck.Rules;
using SecCheck.Rules.Dependencies;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class VulnerableNpmPackageRuleTests : IDisposable
{
    private const string PackageJson = """
        {
          "name": "secret-project",
          "dependencies": {
            "app-lib": "^1.0.0"
          },
          "devDependencies": {
            "tool": "~2.0.0"
          }
        }
        """;

    private const string Root = """
        "": { "name": "secret-project", "dependencies": { "app-lib": "^1.0.0" }, "devDependencies": { "tool": "~2.0.0" } }
        """;

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Direct_package_is_found_on_its_line_with_the_advisorys_severity()
    {
        Project("\"node_modules/app-lib\": { \"version\": \"1.0.0\" }");

        var finding = Assert.Single(Scan(Vulnerable("app-lib", "moderate", "node_modules/app-lib")).Findings);

        Assert.Equal((Severity.Medium, "web/package.json", 4), (finding.Severity, finding.File.RelativePath, finding.Line));
        Assert.Equal("app-lib GHSA-app-lib", finding.Subject);
        Assert.Equal(
            "app-lib 1.0.0 has a known vulnerability in versions <9.0.0: https://github.com/advisories/GHSA-app-lib",
            finding.Message);
    }

    [Fact]
    public void Indirect_package_names_the_one_that_brings_it_in()
    {
        Project("""
            "node_modules/app-lib": { "version": "1.0.0", "dependencies": { "middle": "1" } },
            "node_modules/middle": { "version": "1.0.0", "dependencies": { "deep": "1" } },
            "node_modules/middle/node_modules/deep": { "version": "1.0.0" },
            "node_modules/deep": { "version": "8.0.0", "dev": true },
            "node_modules/tool": { "version": "2.0.0", "dev": true, "dependencies": { "deep": "8" } }
            """);

        var finding = Assert.Single(Scan(Vulnerable("deep", "critical", "node_modules/middle/node_modules/deep")).Findings);

        Assert.Equal((Severity.Critical, 4), (finding.Severity, finding.Line));
        Assert.StartsWith("deep 1.0.0, which comes with app-lib, has", finding.Message);
    }

    [Fact]
    public void Package_for_development_is_low()
    {
        Project("""
            "node_modules/tool": { "version": "2.0.0", "dev": true, "dependencies": { "deep": "8" } },
            "node_modules/deep": { "version": "8.0.0", "dev": true }
            """);

        var finding = Assert.Single(Scan(Vulnerable("deep", "critical", "node_modules/deep")).Findings);

        Assert.Equal((Severity.Low, 7), (finding.Severity, finding.Line));
        Assert.Contains("comes with tool", finding.Message);
        Assert.Contains("only used for development", finding.Message);
    }

    [Fact]
    public void One_copy_in_the_app_is_enough_for_the_full_severity()
    {
        Project("""
            "node_modules/tool": { "version": "2.0.0", "dev": true, "dependencies": { "deep": "8" } },
            "node_modules/tool/node_modules/deep": { "version": "8.0.0", "dev": true },
            "node_modules/app-lib": { "version": "1.0.0", "dependencies": { "deep": "1" } },
            "node_modules/deep": { "version": "1.0.0" }
            """);

        var finding = Assert.Single(
            Scan(Vulnerable("deep", "high", "node_modules/tool/node_modules/deep", "node_modules/deep")).Findings);

        Assert.Equal(Severity.High, finding.Severity);
        Assert.StartsWith("deep 1.0.0 and 8.0.0, which comes with app-lib,", finding.Message);
    }

    [Fact]
    public void Each_advisory_is_one_finding_and_a_reference_to_another_package_is_none()
    {
        Project("\"node_modules/app-lib\": { \"version\": \"1.0.0\" }");

        var result = Scan("""
            "app-lib": { "nodes": ["node_modules/app-lib"], "via": [
              "deep",
              { "url": "https://github.com/advisories/GHSA-1", "severity": "low", "range": "<1.1.0" },
              { "url": "https://github.com/advisories/GHSA-2", "severity": "high", "range": "<0.5.0" },
              { "url": "https://github.com/advisories/GHSA-2", "severity": "high", "range": ">=1.0.0 <1.2.0" } ] }
            """);

        Assert.Equal(["app-lib GHSA-1", "app-lib GHSA-2"], result.Findings.Select(f => f.Subject).Order());
        Assert.Contains(result.Findings, f => f.Message.Contains("in versions <0.5.0 or >=1.0.0 <1.2.0:"));
    }

    [Fact]
    public void Only_names_and_versions_of_public_packages_are_sent()
    {
        Project("""
            "node_modules/app-lib": {
              "version": "1.0.0", "resolved": "https://registry.npmjs.org/app-lib/-/app-lib-1.0.0.tgz", "license": "MIT"
            },
            "node_modules/alias": { "name": "real-name", "version": "3.0.0" },
            "node_modules/@corp/private": { "version": "1.0.0", "resolved": "https://npm.corp.example/private.tgz" },
            "node_modules/from-git": { "version": "1.0.0", "resolved": "git+ssh://git@github.com/corp/x.git#abc" },
            "node_modules/own-part": { "resolved": "packages/own-part", "link": true },
            "packages/own-part": { "version": "1.0.0" }
            """);
        var online = new SavedData();

        var result = _folder.Scan(new VulnerableNpmPackageRule(online));

        using var expected = JsonDocument.Parse("""
            { "lockfileVersion": 3, "requires": true, "packages": {
              "": {},
              "node_modules/app-lib": { "name": "app-lib", "version": "1.0.0" },
              "node_modules/alias": { "name": "real-name", "version": "3.0.0" } } }
            """);
        using var sent = JsonDocument.Parse(online.SentToNpm!);
        Assert.True(JsonElement.DeepEquals(expected.RootElement, sent.RootElement), online.SentToNpm);
        Assert.EndsWith("names were not sent (2)", Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Workspace_uses_the_lock_file_of_the_main_project()
    {
        _folder.With("package.json", """{ "workspaces": ["packages/*"] }""")
            .With("packages/own/package.json", """{ "dependencies": { "app-lib": "1" } }""")
            .With("package-lock.json", """
                { "packages": {
                  "": {},
                  "packages/own": { "dependencies": { "app-lib": "1" } },
                  "node_modules/app-lib": { "version": "1.0.0" } } }
                """);

        var result = Scan(Vulnerable("app-lib", "high", "node_modules/app-lib"));

        Assert.Single(result.Findings);
        Assert.Empty(result.Gaps);
    }

    [Theory]
    [InlineData(null, "no usable package-lock.json")]
    [InlineData("""{ "lockfileVersion": 1, "dependencies": {} }""", "format of npm 6")]
    [InlineData("""{ "packages": { "": { "dependencies": { "app-lib": "^0.9.0" } } } }""", "changed after the last \"npm install\"")]
    public void Lock_file_that_cannot_be_trusted_is_a_limit(string? packageLock, string expected)
    {
        _folder.With("web/package.json", PackageJson);
        if (packageLock is not null)
            _folder.With("web/package-lock.json", packageLock);

        var result = Scan("");

        Assert.Contains(result.Gaps, g => g.Message.Contains(expected));
        Assert.True(result.IsComplete);
    }

    [Theory]
    [InlineData("{ broken", "{}")]
    [InlineData("{}", "{ broken")]
    [InlineData("{}", """{ "packages": [] }""")]
    public void Broken_file_makes_the_scan_incomplete(string packageJson, string packageLock)
    {
        _folder.With("package.json", packageJson).With("package-lock.json", packageLock);

        Assert.False(Scan("").IsComplete);
    }

    private ScanResult Scan(string npmAnswer) =>
        _folder.Scan(new VulnerableNpmPackageRule(new SavedData { NpmAnswer = npmAnswer }));

    private void Project(string packages) => _folder
        .With("web/package.json", PackageJson)
        .With("web/package-lock.json", $$"""{ "lockfileVersion": 3, "packages": { {{Root}}, {{packages}} } }""");

    private static string Vulnerable(string name, string severity, params string[] nodes) => $$"""
        "{{name}}": {
          "nodes": {{JsonSerializer.Serialize(nodes)}},
          "via": [ { "url": "https://github.com/advisories/GHSA-{{name}}", "severity": "{{severity}}", "range": "<9.0.0" } ]
        }
        """;
}
