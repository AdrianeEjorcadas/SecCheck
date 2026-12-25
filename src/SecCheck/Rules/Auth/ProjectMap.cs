using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

/// <summary>
/// Which code runs together. Controllers and the login policy can be in different projects of one solution, but a
/// policy in one API says nothing about another API next to it. Null stands for files outside every project.
/// </summary>
internal sealed class ProjectMap(IReadOnlyList<DotNetProject> projects)
{
    private readonly Dictionary<string, DotNetProject> _byPath =
        projects.ToDictionary(p => p.File.FullPath, StringComparer.OrdinalIgnoreCase);

    /// <summary>The project and everything it references, directly or not.</summary>
    public HashSet<DotNetProject?> WithReferences(DotNetProject? project)
    {
        var found = new HashSet<DotNetProject?>();
        var open = new Stack<DotNetProject?>([project]);
        while (open.TryPop(out var current))
        {
            if (!found.Add(current) || current is null)
                continue;
            foreach (var path in current.ReferencedPaths)
            {
                if (_byPath.TryGetValue(path, out var referenced))
                    open.Push(referenced);
            }
        }

        return found;
    }

    /// <summary>The web apps that contain this project. When there are none, the project is judged on its own.</summary>
    public IReadOnlyList<DotNetProject?> HostsOf(DotNetProject? project)
    {
        List<DotNetProject?> hosts =
            [.. projects.Where(p => p.IsWeb && !p.IsTest && WithReferences(p).Contains(project))];
        return hosts.Count > 0 ? hosts : [project];
    }
}
