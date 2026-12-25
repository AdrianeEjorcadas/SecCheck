using System.Text.Json;
using SecCheck.Online;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="online">Null when the scan must not use the network.</param>
public sealed class VulnerableNpmPackageRule(IOnlineData? online) : IRule
{
    public RuleInfo Info { get; } = new(
        "PKG003",
        "npm package with a known vulnerability",
        "The problem and often a way to use it are public. A package for development does not reach your users, but it "
            + "does run on your computer and your build server.",
        "Read the advisory to see whether your app uses the affected part, then run \"npm audit fix\" and the tests. If "
            + "that does not help, update the package that brings it in, or set the fixed version under \"overrides\" in "
            + "package.json. Do not add --force without checking: it can install a new major version.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var projects = NpmProject.FindAll(context).Where(p => p.Dependencies.Count > 0 || p.Lock is not null).ToList();
        if (projects.Count == 0)
            return [];
        if (online is null)
        {
            context.AddLimit("npm packages were not checked for known vulnerabilities. Add --online to check them");
            return [];
        }

        var findings = new List<Finding>();
        foreach (var project in projects)
        {
            if (project.Lock is not { } locked)
            {
                NoteMissingLock(project, projects, context);
                continue;
            }

            NoteLimits(project, locked, context);
            if (!locked.Installed.Any(package => package.IsFromNpm))
                continue;

            try
            {
                findings.AddRange(ReadReport(online.AuditNpm(locked.ForAudit()), project, locked));
            }
            catch (OnlineDataException e)
            {
                context.AddFailure($"{Info.Id} did not run for {project.File.RelativePath}. {e.Message}");
            }
        }

        return findings;
    }

    private List<Finding> ReadReport(string report, NpmProject project, NpmLock locked)
    {
        using var json = JsonDocument.Parse(report);
        var origins = locked.FindOrigins(project.Dependencies);
        return
        [
            .. from entry in json.RootElement.GetProperty("vulnerabilities").EnumerateObject()
               let copies = entry.Value.GetProperty("nodes").EnumerateArray()
                   .Select(path => locked.Find(path.GetString()!)).OfType<LockedPackage>()
                   .OrderBy(package => package.IsDevelopment).ToList()
               where copies.Count > 0
               // Text instead of an object is the name of another vulnerable package, which has its own entry.
               from advisory in entry.Value.GetProperty("via").EnumerateArray()
                   .Where(via => via.ValueKind == JsonValueKind.Object)
                   .GroupBy(via => via.GetProperty("url").GetString()!)
               select Describe(project, copies, origins.GetValueOrDefault(copies[0].Path), advisory)
        ];
    }

    /// <param name="copies">npm can install several versions of one package. The app's own copies come first.</param>
    private Finding Describe(
        NpmProject project, List<LockedPackage> copies, string? origin, IGrouping<string, JsonElement> advisory)
    {
        var package = copies[0];
        var versions = string.Join(" and ", copies.Select(copy => copy.Version).Distinct());
        var affected = string.Join(" or ", advisory.Select(a => a.GetProperty("range").GetString()).Distinct());
        var bringer = origin is null || package.Path == $"node_modules/{origin}" ? "" : $", which comes with {origin},";
        var use = package.IsDevelopment ? ", but is only used for development" : "";

        return new Finding(
            Info,
            package.IsDevelopment ? Severity.Low : advisory.Max(a => SeverityOf(a.GetProperty("severity").GetString())),
            project.File,
            project.Dependencies.FirstOrDefault(d => d.Name == origin)?.Line,
            // With the advisory, so that ignoring one problem does not hide the next one in the same package.
            $"{package.Name} {advisory.Key.TrimEnd('/').Split('/')[^1]}",
            $"{package.Name} {versions}{bringer} has a known vulnerability in versions {affected}{use}: {advisory.Key}");
    }

    private static void NoteMissingLock(NpmProject project, List<NpmProject> all, ScanContext context)
    {
        // A workspace has no lock file of its own. Its packages are in the one of the main project.
        var isWorkspace = all.Any(other => other.Lock is not null
            && project.Folder.StartsWith(other.Folder, StringComparison.Ordinal)
            && other.Lock.Find(project.Folder[other.Folder.Length..].TrimEnd('/')) is not null);
        if (!isWorkspace)
            context.AddLimit($"{project.File.RelativePath}: npm packages were not checked, because it has no usable package-lock.json");
    }

    private static void NoteLimits(NpmProject project, NpmLock locked, ScanContext context)
    {
        if (!locked.IsUpToDate(project.Dependencies))
        {
            context.AddLimit(
                $"{project.File.RelativePath} changed after the last \"npm install\", so the checked versions can be old");
        }

        var others = locked.Installed.Count(package => !package.IsFromNpm);
        if (others > 0)
        {
            context.AddLimit(
                $"{project.File.RelativePath}: packages that do not come from npmjs.org were not checked, and their "
                    + $"names were not sent ({others})");
        }
    }

    private static Severity SeverityOf(string? level) => level switch
    {
        "info" or "low" => Severity.Low,
        "moderate" => Severity.Medium,
        "critical" => Severity.Critical,
        _ => Severity.High
    };
}
