using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using SecCheck.Online;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="online">Null when the scan must not use the network.</param>
public sealed partial class UnsupportedAngularRule(IOnlineData? online, TimeProvider time) : IRule
{
    /// <summary>A community site. Angular itself only publishes these dates as a web page.</summary>
    public const string ReleasesAddress = "https://endoflife.date/api/angular.json";

    private const string Core = "@angular/core";

    public RuleInfo Info { get; } = new(
        "PKG004",
        "Angular version without security updates",
        "Problems that are found in this version from now on stay open, including ways around Angular's own protection "
            + "against XSS.",
        "Update one major version at a time with \"ng update\", follow https://angular.dev/update-guide, and run the "
            + "tests after each step.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var apps = NpmProject.FindAll(context)
            .SelectMany(project => project.Dependencies.Where(d => d.Name == Core).Take(1), (Project, Angular) => (Project, Angular))
            .ToList();
        if (apps.Count == 0)
            yield break;
        if (online is null)
        {
            context.AddLimit("Angular versions were not checked for support. Add --online to check them");
            yield break;
        }

        if (Download(online, context) is not { } releases)
            yield break;

        var today = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime);
        var newest = releases.Values.Where(r => r.Released <= today && r.SupportEnds >= today).MaxBy(r => r.Version);

        foreach (var (project, angular) in apps)
        {
            var version = project.Lock?.Find($"node_modules/{Core}")?.Version ?? angular.Range;
            if (Major().Match(version) is not { Success: true } match
                || !releases.TryGetValue(int.Parse(match.Value, CultureInfo.InvariantCulture), out var release))
            {
                context.AddLimit($"{project.File.RelativePath}: the end of support of Angular {version} is not known here");
                continue;
            }

            if (release.SupportEnds is not { } end || end >= today)
                continue;

            var advice = newest is null ? "" : $". Angular {newest.Version} has them until {newest.SupportEnds:yyyy-MM-dd}";
            yield return new Finding(
                Info, Severity.Medium, project.File, angular.Line, $"Angular {release.Version}",
                $"Angular {release.Version} has had no security updates since {end:yyyy-MM-dd}{advice}");
        }
    }

    private Dictionary<int, Release>? Download(IOnlineData source, ScanContext context)
    {
        try
        {
            using var json = JsonDocument.Parse(source.Download(ReleasesAddress));
            return json.RootElement.EnumerateArray()
                .Select(release => new Release(
                    int.Parse(release.GetProperty("cycle").GetString()!, CultureInfo.InvariantCulture),
                    DateOnly.Parse(release.GetProperty("releaseDate").GetString()!, CultureInfo.InvariantCulture),
                    // Is false instead of a date when the end is not planned yet.
                    release.GetProperty("eol") is { ValueKind: JsonValueKind.String } date
                        ? DateOnly.Parse(date.GetString()!, CultureInfo.InvariantCulture)
                        : null))
                .ToDictionary(release => release.Version);
        }
        catch (OnlineDataException e)
        {
            context.AddFailure($"{Info.Id} did not run. {e.Message}");
            return null;
        }
    }

    // The first number of 21.2.28, ^21.2.0 and ~21.
    [GeneratedRegex("""\d+""")]
    private static partial Regex Major();

    private sealed record Release(int Version, DateOnly Released, DateOnly? SupportEnds);
}
