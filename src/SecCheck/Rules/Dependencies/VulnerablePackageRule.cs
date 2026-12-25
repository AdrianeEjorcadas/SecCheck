using NuGet.Versioning;
using SecCheck.Online;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="online">Null when the scan must not use the network.</param>
public sealed class VulnerablePackageRule(IOnlineData? online, FrameworkPackages framework) : IRule
{
    public RuleInfo Info { get; } = new(
        "PKG001",
        "NuGet package with a known vulnerability",
        "The problem and often a way to use it are public, so attackers can look for apps with this version.",
        "Read the advisory to see whether your app uses the affected part, then update the package. If it comes with "
            + "another package, update that one. If that does not help, add a reference to the fixed version yourself.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        NoteOldFormat(context);
        if (context.Projects.Count == 0)
            return [];
        if (online is null)
        {
            context.AddLimit("NuGet packages were not checked for known vulnerabilities. Add --online to check them");
            return [];
        }

        NuGetAdvisories advisories;
        try
        {
            advisories = NuGetAdvisories.Download(online);
        }
        catch (OnlineDataException e)
        {
            context.AddFailure($"{Info.Id} did not run. {e.Message}");
            return [];
        }

        List<Hit> hits =
        [
            .. from project in context.Projects
               from package in PackagesOf(project, context, advisories)
               from advisory in advisories.For(package.Id, package.Version)
               select new Hit(project, package, advisory)
        ];

        // A package behind a referenced project is reported there, where it can be updated.
        var known = hits.Where(h => !h.Package.IsFromProject).Select(Identity).ToHashSet();
        return hits
            .Where(h => !h.Package.IsFromProject || !known.Contains(Identity(h)))
            .DistinctBy(h => (h.Project, Identity(h)))
            .Select(Describe);

        static (string, NuGetVersion, string) Identity(Hit hit) =>
            (hit.Package.Id.ToLowerInvariant(), hit.Package.Version, hit.Advisory.Id);
    }

    private Finding Describe(Hit hit)
    {
        var (project, package, advisory) = hit;
        var named = package.BroughtInBy ?? package.Id;
        var origin = package.BroughtInBy is null ? "" : $", which comes with {named},";
        var solution = advisory.Affected switch
        {
            { HasUpperBound: false } => "no fixed version is listed",
            { IsMaxInclusive: true, MaxVersion: var last } => $"in versions up to {last}",
            { MaxVersion: var first } => $"fixed in {first}"
        };

        return new Finding(
            Info,
            project.IsTest ? Severity.Low : advisory.Severity,
            project.File,
            project.PackageReferences
                .FirstOrDefault(r => r.Id.Equals(named, StringComparison.OrdinalIgnoreCase))?.Line,
            // With the advisory, so that ignoring one problem does not hide the next one in the same package.
            $"{package.Id} {advisory.Id}",
            $"{package.Id} {package.Version}{origin} has a known vulnerability, {solution}: {advisory.Address}");
    }

    private IEnumerable<ResolvedPackage> PackagesOf(
        DotNetProject project, ScanContext context, NuGetAdvisories advisories)
    {
        var restored = RestoredPackages.Load(project, context);
        if (restored?.IsUpToDate(project) != true)
            return DirectPackagesOf(project, context, wasRestored: restored is not null);

        var replaced = restored.Packages
            .Where(p => framework.Replaces(p, restored.SharedFrameworks))
            .ToHashSet();
        foreach (var package in replaced.Where(p => advisories.For(p.Id, p.Version).Any()))
        {
            context.AddLimit(
                $"{project.File.RelativePath}: {package.Id} {package.Version} has a known vulnerability, but was left "
                    + $"out, because {package.Framework} uses its own newer copy");
        }

        return restored.Packages.Where(p => !replaced.Contains(p));
    }

    private static List<ResolvedPackage> DirectPackagesOf(
        DotNetProject project, ScanContext context, bool wasRestored)
    {
        if (project.PackageReferences.Count == 0 && project.ReferencedPaths.Count == 0)
            return [];

        context.AddLimit(
            $"{project.File.RelativePath}: only packages in the project file itself were checked, because it "
                + $"{(wasRestored ? "changed after the last restore" : "is not restored")}. Run \"dotnet restore\" first");

        var packages = new List<ResolvedPackage>();
        foreach (var reference in project.PackageReferences)
        {
            // "1.2.3" means 1.2.3 or higher, and restore takes the lowest one that exists.
            if (reference.Version is { } text && !text.Contains('*')
                && VersionRange.TryParse(text, out var range) && range.MinVersion is { } version)
                packages.Add(new ResolvedPackage(reference.Id, version, "", null, IsFromProject: false));
            else
                context.AddLimit($"{project.File.RelativePath}: the version of {reference.Id} is only known after a restore");
        }

        return packages;
    }

    private static void NoteOldFormat(ScanContext context)
    {
        foreach (var file in context.Files.Where(f => f.Name.Equals("packages.config", StringComparison.OrdinalIgnoreCase)))
            context.AddLimit($"{file.RelativePath}: packages in this older format are not checked");
    }

    private sealed record Hit(DotNetProject Project, ResolvedPackage Package, Advisory Advisory);
}
