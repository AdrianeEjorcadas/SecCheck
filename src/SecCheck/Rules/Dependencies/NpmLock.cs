using System.Text.Json;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="Path">Such as node_modules/a/node_modules/b, which is the copy of b that only a uses.</param>
/// <param name="IsDevelopment">True when nothing in the app itself needs it, such as a build tool.</param>
internal sealed record LockedPackage(
    string Path, string Name, string? Version, bool IsDevelopment, string? Source, bool IsLink,
    IReadOnlyDictionary<string, string> Dependencies)
{
    public bool IsInstalled => Path.Contains("node_modules/") && !IsLink && Version is not null;

    /// <summary>Also true when the file does not say where it came from, as for packages inside another one.</summary>
    public bool IsFromNpm => Source?.StartsWith("https://registry.npmjs.org/", StringComparison.Ordinal) != false;
}

/// <summary>package-lock.json: the exact packages that "npm ci" installs.</summary>
internal sealed class NpmLock
{
    private readonly Dictionary<string, LockedPackage> _packages;

    private NpmLock(JsonElement packages) =>
        _packages = packages.EnumerateObject().Select(Read).ToDictionary(package => package.Path);

    public IEnumerable<LockedPackage> Installed => _packages.Values.Where(package => package.IsInstalled);

    /// <summary>Null when it is missing or cannot be used. Only the last one is recorded here.</summary>
    public static NpmLock? Load(SourceFile packageJson, ScanContext context)
    {
        var path = packageJson.RelativePath[..^packageJson.Name.Length] + "package-lock.json";
        if (context.Files.FirstOrDefault(f => f.RelativePath == path) is not { } file
            || context.ReadText(file) is not { } text)
            return null;

        try
        {
            using var json = JsonDocument.Parse(text);
            if (json.RootElement.TryGetProperty("packages", out var packages))
                return new NpmLock(packages);

            context.AddLimit($"{path} has the format of npm 6 and was skipped. Run \"npm install\" with a newer npm first");
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            context.AddFailure($"{path} could not be understood");
        }

        return null;
    }

    public LockedPackage? Find(string path) => _packages.GetValueOrDefault(path);

    /// <summary>False when package.json changed after the last "npm install".</summary>
    public bool IsUpToDate(IReadOnlyList<NpmDependency> dependencies) =>
        Find("") is not { } root
        || (root.Dependencies.Count == dependencies.DistinctBy(d => d.Name).Count()
            && dependencies.All(d => root.Dependencies.GetValueOrDefault(d.Name) == d.Range));

    /// <summary>For each installed path, the package in package.json that it is or that it comes with.</summary>
    public IReadOnlyDictionary<string, string> FindOrigins(IReadOnlyList<NpmDependency> dependencies)
    {
        // Breadth first, so the shortest way in wins, and the app's own packages before its development tools.
        var origins = new Dictionary<string, string>();
        var open = new Queue<(LockedPackage Package, string Origin)>();
        foreach (var dependency in dependencies.OrderBy(d => d.IsDevelopment))
        {
            if (Resolve("", dependency.Name) is { } package)
                open.Enqueue((package, dependency.Name));
        }

        while (open.TryDequeue(out var next))
        {
            if (!origins.TryAdd(next.Package.Path, next.Origin))
                continue;
            foreach (var name in next.Package.Dependencies.Keys)
            {
                if (Resolve(next.Package.Path, name) is { } package)
                    open.Enqueue((package, next.Origin));
            }
        }

        return origins;
    }

    /// <summary>
    /// A lock file with only names and versions. Leaves out the project itself, and packages from other places, whose
    /// names can be private.
    /// </summary>
    public string ForAudit() => JsonSerializer.Serialize(new
    {
        lockfileVersion = 3,
        requires = true,
        packages = Installed.Where(package => package.IsFromNpm)
            .ToDictionary(package => package.Path, package => (object)new { name = package.Name, version = package.Version })
            .Prepend(new KeyValuePair<string, object>("", new { }))
            .ToDictionary()
    });

    /// <summary>Finds a package like Node.js does: first in the folder of the one that asks, then further up.</summary>
    private LockedPackage? Resolve(string from, string name)
    {
        while (true)
        {
            if (Find(from.Length == 0 ? $"node_modules/{name}" : $"{from}/node_modules/{name}") is { } package)
                return package.IsLink && package.Source is { } target ? Find(target) : package;
            if (from.Length == 0)
                return null;

            var end = from.LastIndexOf("node_modules/", StringComparison.Ordinal);
            from = end <= 0 ? "" : from[..(end - 1)];
        }
    }

    private static LockedPackage Read(JsonProperty entry)
    {
        var path = entry.Name;
        var value = entry.Value;
        var start = path.LastIndexOf("node_modules/", StringComparison.Ordinal);
        string[] sections = path.Contains("node_modules/")
            ? ["dependencies", "optionalDependencies", "peerDependencies"]
            : ["dependencies", "optionalDependencies", "devDependencies"]; // The project itself or a workspace.

        return new LockedPackage(
            path,
            Text("name") ?? (start < 0 ? path : path[(start + "node_modules/".Length)..]), // Only written for an alias.
            Text("version"),
            IsTrue("dev"),
            Text("resolved"),
            IsTrue("link"),
            sections
                .SelectMany(section => value.TryGetProperty(section, out var found) ? found.EnumerateObject() : [])
                .DistinctBy(dependency => dependency.Name)
                .ToDictionary(dependency => dependency.Name, dependency => dependency.Value.GetString() ?? ""));

        string? Text(string name) => value.TryGetProperty(name, out var found) ? found.GetString() : null;
        bool IsTrue(string name) => value.TryGetProperty(name, out var found) && found.ValueKind == JsonValueKind.True;
    }
}
