using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using NuGet.Versioning;

namespace SecCheck.Rules.Dependencies;

/// <summary>
/// Knows which old packages, such as System.Net.Http 4.3.0, are part of .NET itself today. An app then uses the copy of
/// its framework, even if the old package is still in its list. The .NET SDK contains this knowledge.
/// </summary>
/// <param name="folders">Where to look for reference packs, such as Microsoft.NETCore.App.Ref.</param>
public sealed partial class FrameworkPackages(IReadOnlyList<string> folders)
{
    private readonly Dictionary<(string Pack, string Channel), Dictionary<string, NuGetVersion>> _packs = [];

    /// <summary>
    /// Uses this computer's folders, and not the ones that project.assets.json names: a scanned project must not decide
    /// which folders are opened.
    /// </summary>
    public static FrameworkPackages OfThisComputer()
    {
        var dotnet = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new FrameworkPackages([Path.Combine(dotnet, "packs"), Path.Combine(home, ".nuget", "packages")]);
    }

    /// <summary>True when the framework has the same version of this package or a newer one.</summary>
    internal bool Replaces(ResolvedPackage package, IEnumerable<string> sharedFrameworks)
    {
        if (Channel().Match(package.Framework) is not { Success: true } match)
            return false;

        return sharedFrameworks.Any(shared =>
            PackOf($"{shared}.Ref", match.Groups["channel"].Value).TryGetValue(package.Id, out var included)
            && included >= package.Version);
    }

    private Dictionary<string, NuGetVersion> PackOf(string pack, string channel)
    {
        if (!_packs.TryGetValue((pack, channel), out var packages))
            _packs[(pack, channel)] = packages = Read(pack, channel);
        return packages;
    }

    private Dictionary<string, NuGetVersion> Read(string pack, string channel)
    {
        // The local package folder has lower case names, which matters on Linux.
        var file = folders
            .SelectMany(folder => (string[])[Path.Combine(folder, pack), Path.Combine(folder, pack.ToLowerInvariant())])
            .Where(Directory.Exists)
            .SelectMany(folder => Directory.EnumerateDirectories(folder, $"{channel}.*"))
            .Select(folder => Path.Combine(folder, "data", "PackageOverrides.txt"))
            .FirstOrDefault(File.Exists);

        var packages = new Dictionary<string, NuGetVersion>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in file is null ? [] : File.ReadLines(file))
        {
            if (line.Split('|') is [var id, var version] && NuGetVersion.TryParse(version.Trim(), out var parsed))
                packages[id.Trim()] = parsed;
        }

        return packages;
    }

    [GeneratedRegex("""^net(?<channel>\d+\.\d+)(-|$)""", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture)]
    private static partial Regex Channel();
}
