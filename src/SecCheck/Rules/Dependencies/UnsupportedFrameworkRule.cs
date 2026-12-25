using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecCheck.Online;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="online">Null when the scan must not use the network.</param>
public sealed partial class UnsupportedFrameworkRule(IOnlineData? online, TimeProvider time) : IRule
{
    public const string ReleasesAddress =
        "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json";

    public RuleInfo Info { get; } = new(
        "PKG002",
        ".NET version without security updates",
        "Problems that are found in this version from now on stay open, and attackers can read about them in the fixes "
            + "for newer versions.",
        "Raise the target framework to a supported version, preferably an LTS one, update the Microsoft packages to the "
            + "same major version, and run the tests.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        if (context.Projects.Count == 0)
            yield break;
        if (online is null)
        {
            context.AddLimit(".NET versions were not checked for support. Add --online to check them");
            yield break;
        }

        if (Download(online, context) is not { } releases)
            yield break;

        var today = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime);
        var newest = releases.Values
            .Where(r => r.IsLongTerm && r.IsReleased && r.SupportEnds >= today)
            .MaxBy(r => r.SupportEnds);

        foreach (var project in context.Projects)
        {
            foreach (var (framework, line) in FrameworksOf(project, context))
            {
                if (framework.StartsWith("netstandard", StringComparison.OrdinalIgnoreCase))
                    continue; // Only a contract. The app that uses the library decides what it runs on.

                if (Channel().Match(framework) is not { Success: true } match
                    || !releases.TryGetValue(match.Groups["version"].Value, out var release))
                {
                    context.AddLimit($"{project.File.RelativePath}: the end of support of {framework} is not known here");
                    continue;
                }

                if (release.SupportEnds is not { } end || end >= today)
                    continue;

                var advice = newest is null ? "" : $". .NET {newest.Version} has them until {newest.SupportEnds:yyyy-MM-dd}";
                yield return new Finding(
                    Info, project.IsTest ? Severity.Low : Severity.Medium, project.File, line, framework,
                    $"{framework} has had no security updates since {end:yyyy-MM-dd}{advice}");
            }
        }
    }

    private static IEnumerable<(string Name, int? Line)> FrameworksOf(DotNetProject project, ScanContext context)
    {
        if (project.TargetFrameworks.Count > 0 && !project.TargetFrameworks.Any(f => f.Name.Contains('$')))
            return project.TargetFrameworks.Select(f => (f.Name, (int?)f.Line));
        if (RestoredPackages.Load(project, context) is { } restored)
            return restored.Frameworks.Select(name => (name, (int?)null));

        context.AddLimit($"{project.File.RelativePath}: its .NET version is set elsewhere. Run \"dotnet restore\" first");
        return [];
    }

    private Dictionary<string, Release>? Download(IOnlineData source, ScanContext context)
    {
        try
        {
            using var json = JsonDocument.Parse(source.Download(ReleasesAddress));
            return json.RootElement.GetProperty("releases-index").EnumerateArray()
                .Select(release => new Release(
                    release.GetProperty("channel-version").GetString()!,
                    release.GetProperty("release-type").GetString() == "lts",
                    release.GetProperty("support-phase").GetString() is not ("preview" or "go-live"),
                    release.GetProperty("eol-date").GetString() is { } date
                        ? DateOnly.Parse(date, CultureInfo.InvariantCulture)
                        : null))
                .ToDictionary(release => release.Version);
        }
        catch (OnlineDataException e)
        {
            context.AddFailure($"{Info.Id} did not run. {e.Message}");
            return null;
        }
    }

    // net10.0, net9.0-windows and netcoreapp3.1, but not net48.
    [GeneratedRegex("""^net(coreapp)?(?<version>\d+\.\d+)(-|$)""", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture)]
    private static partial Regex Channel();

    private sealed record Release(string Version, bool IsLongTerm, bool IsReleased, DateOnly? SupportEnds);
}
