using System.Text.Json;
using NuGet.Versioning;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="BroughtInBy">
/// The package or project in the .csproj that this one comes with, or null when it is in the .csproj itself.
/// </param>
internal sealed record ResolvedPackage(
    string Id, NuGetVersion Version, string Framework, string? BroughtInBy, bool IsFromProject);

/// <summary>
/// The packages that "dotnet restore" chose, from obj/project.assets.json. Reading that file is safe. Running a dotnet
/// command is not: it also runs whatever the scanned project tells it to.
/// </summary>
internal sealed class RestoredPackages
{
    private readonly Dictionary<string, VersionRange> _requested;

    private RestoredPackages(JsonElement root)
    {
        var frameworks = root.GetProperty("project").GetProperty("frameworks").EnumerateObject().ToList();
        // "net10.0-windows" in the project is "net10.0-windows7.0" here, with the original name as its alias.
        Frameworks =
        [
            .. frameworks.Select(f => f.Value.TryGetProperty("targetAlias", out var alias) ? alias.GetString()! : f.Name)
        ];
        SharedFrameworks =
        [
            .. frameworks.SelectMany(f => Children(f.Value, "frameworkReferences")).Select(r => r.Name).Distinct()
        ];
        _requested = frameworks
            .SelectMany(f => Children(f.Value, "dependencies"))
            .Where(d => d.Value.TryGetProperty("version", out _))
            .DistinctBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                d => d.Name, d => VersionRange.Parse(d.Value.GetProperty("version").GetString()!),
                StringComparer.OrdinalIgnoreCase);
        Packages = [.. root.GetProperty("targets").EnumerateObject().SelectMany(ReadTarget).Distinct()];
    }

    public IReadOnlyList<string> Frameworks { get; }

    /// <summary>Such as Microsoft.AspNetCore.App.</summary>
    public IReadOnlyList<string> SharedFrameworks { get; }

    public IReadOnlyList<ResolvedPackage> Packages { get; }

    /// <summary>Null when the project was not restored, or when its file cannot be used.</summary>
    public static RestoredPackages? Load(DotNetProject project, ScanContext context)
    {
        var path = Path.Combine(project.Folder, "obj", "project.assets.json");
        if (!File.Exists(path))
            return null;

        var relative = Path.GetRelativePath(context.Root, path).Replace('\\', '/');
        if (context.ReadText(new SourceFile(path, relative)) is not { } text)
            return null;

        try
        {
            using var json = JsonDocument.Parse(text);
            return new RestoredPackages(json.RootElement);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException
            or ArgumentException or FormatException)
        {
            context.AddFailure($"{relative} could not be understood");
            return null;
        }
    }

    /// <summary>False when the project changed after the last restore.</summary>
    public bool IsUpToDate(DotNetProject project) =>
        project.PackageReferences.All(reference =>
            reference.IsConditional
            || (_requested.TryGetValue(reference.Id, out var requested)
                && (!VersionRange.TryParse(reference.Version ?? "", out var written)
                    || Equals(written.MinVersion, requested.MinVersion))))
        && (project.TargetFrameworks.Count == 0
            || project.TargetFrameworks.Any(f => f.Name.Contains('$'))
            || project.TargetFrameworks.All(f => Frameworks.Contains(f.Name, StringComparer.OrdinalIgnoreCase)));

    private IEnumerable<ResolvedPackage> ReadTarget(JsonProperty target)
    {
        var framework = target.Name.Split('/')[0]; // "net10.0/win-x64" has the packages for one platform.
        var libraries = target.Value.EnumerateObject()
            .Select(library => (Name: library.Name.Split('/'), library.Value))
            .Select(library => new Library(
                library.Name[0],
                NuGetVersion.Parse(library.Name[1]),
                library.Value.GetProperty("type").GetString() == "project",
                [.. Children(library.Value, "dependencies").Select(d => d.Name)]))
            .ToDictionary(library => library.Id, StringComparer.OrdinalIgnoreCase);

        // Walks from what the .csproj names to everything behind it. Breadth first, so the shortest way in wins, and
        // packages before projects, because a package can be updated in this .csproj.
        var origins = new Dictionary<string, Library>(StringComparer.OrdinalIgnoreCase);
        var open = new Queue<(Library Library, Library Origin)>(libraries.Values
            .Where(library => library.IsProject || _requested.ContainsKey(library.Id))
            .OrderBy(library => library.IsProject)
            .Select(library => (library, library)));
        while (open.TryDequeue(out var next))
        {
            if (!origins.TryAdd(next.Library.Id, next.Origin))
                continue;
            foreach (var dependency in next.Library.Dependencies)
            {
                if (libraries.TryGetValue(dependency, out var library))
                    open.Enqueue((library, next.Origin));
            }
        }

        return
            from library in libraries.Values
            where !library.IsProject
            let isDirect = _requested.ContainsKey(library.Id)
            let origin = isDirect ? null : origins.GetValueOrDefault(library.Id)
            select new ResolvedPackage(
                library.Id, library.Version, framework, origin?.Id, origin?.IsProject == true);
    }

    private static IEnumerable<JsonProperty> Children(JsonElement element, string name) =>
        element.TryGetProperty(name, out var child) ? child.EnumerateObject() : [];

    private sealed record Library(string Id, NuGetVersion Version, bool IsProject, IReadOnlyList<string> Dependencies);
}
