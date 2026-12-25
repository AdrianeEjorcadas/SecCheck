using SecCheck.Rules;
using SecCheck.Rules.Dependencies;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class VulnerablePackageRuleTests : IDisposable
{
    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("1.0.0", "GHSA-bad")]
    [InlineData("1.4.0", "GHSA-bad GHSA-new")] // The second is only in the update list.
    [InlineData("1.5.0", "GHSA-new")]
    [InlineData("1.5.0-beta.1", "GHSA-bad GHSA-new")]
    [InlineData("1.6.0", "")]
    public void Version_decides_which_advisories_apply(string version, string expected)
    {
        Project("App", Reference("Bad.Package", version));

        Assert.Equal(
            expected.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(id => $"Bad.Package {id}"),
            Scan().Findings.Select(f => f.Subject).Order());
    }

    [Fact]
    public void Finding_names_the_line_the_fix_and_the_advisory()
    {
        Project("App", Reference("Bad.Package", "1.0.0"));

        var finding = Assert.Single(Scan().Findings);

        Assert.Equal((Severity.High, 4), (finding.Severity, finding.Line));
        Assert.Contains("fixed in 1.5.0: https://github.com/advisories/GHSA-bad", finding.Message);
    }

    [Theory]
    [InlineData("Bad.Package", "1.0.0", "fixed in 1.5.0:")]
    [InlineData("Worse.Package", "2.0.0", "in versions up to 3.0.0:")] // The list has the last bad one, not the first good one.
    [InlineData("Hopeless.Package", "1.0.0", "no fixed version is listed:")]
    public void Message_says_which_version_to_leave_behind(string id, string version, string expected)
    {
        Project("App", Reference(id, version));

        Assert.Contains(expected, Assert.Single(Scan().Findings).Message);
    }

    [Fact]
    public void Indirect_package_names_the_one_that_brings_it_in()
    {
        Project("App", Reference("Good.Package", "1.0.0"));
        Restored("App", """
            "Good.Package/1.0.0": { "type": "package", "dependencies": { "Middle": "1.0.0" } },
            "Middle/1.0.0": { "type": "package", "dependencies": { "Worse.Package": "2.0.0" } },
            "Worse.Package/2.1.0": { "type": "package" }
            """, "\"Good.Package\": { \"version\": \"[1.0.0, )\" }");

        var finding = Assert.Single(Scan().Findings);

        Assert.Equal((Severity.Critical, 4), (finding.Severity, finding.Line));
        Assert.Contains("Worse.Package 2.1.0, which comes with Good.Package,", finding.Message);
    }

    [Fact]
    public void Package_behind_another_project_is_reported_once_at_that_project()
    {
        Project("App", "");
        Restored("App", """
            "Data/1.0.0": { "type": "project", "dependencies": { "Bad.Package": "1.0.0" } },
            "Bad.Package/1.0.0": { "type": "package" }
            """, "");
        Project("Data", Reference("Bad.Package", "1.0.0"));

        Assert.Equal("Data/Data.csproj", Assert.Single(Scan().Findings).File.RelativePath);
    }

    [Fact]
    public void Old_package_that_the_framework_replaces_is_a_limit()
    {
        Project("App", Reference("System.Old", "4.3.0"));
        Restored("App", "\"System.Old/4.3.0\": { \"type\": \"package\" }", "\"System.Old\": { \"version\": \"[4.3.0, )\" }");
        Assert.Single(Scan().Findings);

        _folder.With("packs/Microsoft.NETCore.App.Ref/10.0.2/data/PackageOverrides.txt", "Other|1.0.0\nSystem.Old|4.3.0\n");

        var result = Scan();
        Assert.Empty(result.Findings);
        Assert.Contains(result.Gaps, g => g.Message.Contains("System.Old 4.3.0") && g.Message.Contains("its own newer copy"));
    }

    [Theory]
    [InlineData("10.0.2", "4.2.0")] // The framework has an older one, so the package wins.
    [InlineData("9.0.1", "4.3.0")] // Another version of .NET.
    public void Old_package_stays_when_the_framework_does_not_replace_it(string pack, string included)
    {
        Project("App", Reference("System.Old", "4.3.0"));
        Restored("App", "\"System.Old/4.3.0\": { \"type\": \"package\" }", "\"System.Old\": { \"version\": \"[4.3.0, )\" }");
        _folder.With($"packs/Microsoft.NETCore.App.Ref/{pack}/data/PackageOverrides.txt", $"System.Old|{included}");

        Assert.Single(Scan().Findings);
    }

    [Theory]
    [InlineData("1.0.0", "before restore", "is not restored")]
    [InlineData("1.0.0", "[1.6.0, )", "changed after the last restore")]
    public void Without_a_current_restore_only_direct_packages_are_checked(string version, string restored, string reason)
    {
        Project("App", Reference("Bad.Package", version));
        if (restored != "before restore")
            Restored("App", "\"Bad.Package/1.6.0\": { \"type\": \"package\" }", $"\"Bad.Package\": {{ \"version\": \"{restored}\" }}");

        var result = Scan();

        Assert.Single(result.Findings);
        Assert.Contains(result.Gaps, g => g.Message.Contains(reason) && !g.IsFailure);
    }

    [Theory]
    [InlineData("<PackageReference Include=\"Bad.Package\" />")]
    [InlineData("<PackageReference Include=\"Bad.Package\" Version=\"1.*\" />")]
    [InlineData("<PackageReference Include=\"Bad.Package\" Version=\"$(BadVersion)\" />")]
    public void Version_that_only_restore_knows_is_a_limit(string reference)
    {
        Project("App", reference);

        var result = Scan();

        Assert.Empty(result.Findings);
        Assert.Contains(result.Gaps, g => g.Message.Contains("the version of Bad.Package is only known after a restore"));
    }

    [Fact]
    public void Broken_restore_file_makes_the_scan_incomplete()
    {
        Project("App", Reference("Bad.Package", "1.0.0"));
        _folder.With("App/obj/project.assets.json", "{ }");

        Assert.False(Scan().IsComplete);
    }

    [Fact]
    public void Test_project_is_low_and_the_older_format_is_a_limit()
    {
        _folder.With("T/T.csproj", TestFolder.TestProject.Replace("</ItemGroup>", Reference("Worse.Package", "2.0.0") + "</ItemGroup>"))
            .With("Old/packages.config", "<packages />");

        var result = Scan();

        Assert.Equal(Severity.Low, Assert.Single(result.Findings).Severity);
        Assert.Contains(result.Gaps, g => g.Message.StartsWith("Old/packages.config"));
    }

    [LinkFact]
    public void Linked_file_of_a_restore_is_not_followed()
    {
        _folder.With("App/App.csproj", TestFolder.WebProject).With("other.json", "{ }")
            .WithLink("App/obj/project.assets.json", Path.Combine("..", "..", "other.json"));

        var result = Scan();

        Assert.Contains(new Gap("App/obj/project.assets.json is a link to another file and was skipped", false), result.Gaps);
        Assert.True(result.IsComplete);
    }

    private ScanResult Scan() => _folder.Scan(
        new VulnerablePackageRule(new SavedData(), new FrameworkPackages([Path.Combine(_folder.Root, "packs")])));

    private static string Reference(string id, string version) =>
        $"""<PackageReference Include="{id}" Version="{version}" />""";

    private void Project(string name, string references) => _folder.With($"{name}/{name}.csproj", $"""
        <Project Sdk="Microsoft.NET.Sdk.Web">
          <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
          <ItemGroup>
            {references}
          </ItemGroup>
        </Project>
        """);

    private void Restored(string name, string libraries, string dependencies) =>
        _folder.With($"{name}/obj/project.assets.json", $$"""
            {
              "targets": { "net10.0": { {{libraries}} } },
              "project": { "frameworks": { "net10.0": {
                "dependencies": { {{dependencies}} },
                "frameworkReferences": { "Microsoft.NETCore.App": {} }
              } } }
            }
            """);
}
