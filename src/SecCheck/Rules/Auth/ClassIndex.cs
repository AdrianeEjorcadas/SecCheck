using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

/// <summary>A class with all of its partial declarations.</summary>
internal sealed record ClassInfo(
    string Name, string Namespace, DotNetProject? Project,
    IReadOnlyList<(CSharpFile File, ClassDeclarationSyntax Syntax)> Parts)
{
    public IEnumerable<AttributeSyntax> Attributes =>
        Parts.SelectMany(p => p.Syntax.AttributeLists).SelectMany(list => list.Attributes);

    public IEnumerable<string> BaseNames =>
        Parts.SelectMany(p => p.Syntax.BaseList?.Types ?? []).Select(t => t.Type.SimpleName());

    public bool Has(SyntaxKind modifier) => Parts.Any(p => p.Syntax.Modifiers.Any(modifier));
}

/// <param name="Classes">The class itself, then its base classes, as far as their source is in the scan.</param>
/// <param name="ExternalBase">The first base class without source, such as ControllerBase.</param>
internal sealed record ClassChain(IReadOnlyList<ClassInfo> Classes, string? ExternalBase);

internal sealed class ClassIndex
{
    private readonly ILookup<string, ClassInfo> _byName;
    private readonly ProjectMap _projects;

    public ClassIndex(ScanContext context, ProjectMap projects)
    {
        _projects = projects;
        All =
        [
            .. from file in context.CSharpFiles
               where !file.IsTestCode
               from syntax in file.Root.DescendantNodes().OfType<ClassDeclarationSyntax>()
               group (file, syntax) by (file.Project, Space: NamespaceOf(syntax), Name: syntax.Identifier.ValueText)
               into parts
               select new ClassInfo(parts.Key.Name, parts.Key.Space, parts.Key.Project, [.. parts])
        ];
        _byName = All.ToLookup(c => c.Name);
    }

    public IReadOnlyList<ClassInfo> All { get; }

    public ClassChain ChainOf(ClassInfo start)
    {
        var classes = new List<ClassInfo> { start };
        while (true)
        {
            var current = classes[^1];
            var next = current.BaseNames.Select(name => Resolve(name, current)).FirstOrDefault(c => c is not null);
            if (next is null || classes.Contains(next))
                return new ClassChain(classes, current.BaseNames.FirstOrDefault(name => !IsInterfaceName(name)));
            classes.Add(next);
        }
    }

    /// <summary>Null when the source is not in the scan, or when several classes could be meant.</summary>
    public ClassInfo? Resolve(string name, ClassInfo from)
    {
        var reachable = _projects.WithReferences(from.Project);
        var candidates = _byName[name].Where(c => c != from && reachable.Contains(c.Project)).ToList();
        return candidates.Count == 1
            ? candidates[0]
            : candidates.SingleOrDefault(c => c.Project == from.Project && c.Namespace == from.Namespace);
    }

    private static bool IsInterfaceName(string name) => name is ['I', var second, ..] && char.IsUpper(second);

    private static string NamespaceOf(ClassDeclarationSyntax syntax) => string.Join('.', syntax.Ancestors()
        .Select(node => node switch
        {
            BaseNamespaceDeclarationSyntax space => space.Name.ToString(),
            TypeDeclarationSyntax outer => outer.Identifier.ValueText,
            _ => null
        })
        .Where(name => name is not null)
        .Reverse());
}
