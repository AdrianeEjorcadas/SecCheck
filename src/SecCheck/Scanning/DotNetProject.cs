using System.Xml;
using System.Xml.Linq;

namespace SecCheck.Scanning;

/// <param name="Version">As written in the project, or null when it is set somewhere else.</param>
/// <param name="IsConditional">Only used in some builds, so it can be missing from the restored packages.</param>
public sealed record PackageReference(string Id, string? Version, int Line, bool IsConditional);

/// <param name="Name">As written in the project, such as net10.0.</param>
public sealed record TargetFramework(string Name, int Line);

/// <summary>The few facts about a .csproj that rules need. Read as XML, so that the project never has to build.</summary>
public sealed class DotNetProject
{
    private static readonly string[] TestPackages = ["Microsoft.NET.Test.Sdk", "xunit", "NUnit", "MSTest", "TUnit"];

    private DotNetProject(SourceFile file, XElement root)
    {
        File = file;
        Folder = Path.GetDirectoryName(file.FullPath)!;

        var sdk = (string?)root.Attribute("Sdk") ?? "";
        var elements = root.Descendants().ToLookup(e => e.Name.LocalName);

        IsWeb = sdk.StartsWith("Microsoft.NET.Sdk.Web", StringComparison.OrdinalIgnoreCase)
            || elements["FrameworkReference"].Any(e => Include(e) == "Microsoft.AspNetCore.App");
        IsTest = sdk.StartsWith("MSTest.Sdk", StringComparison.OrdinalIgnoreCase)
            || elements["IsTestProject"].Any(e => e.Value.Trim().Equals("true", StringComparison.OrdinalIgnoreCase))
            || elements["PackageReference"].Any(e => TestPackages.Contains(Include(e), StringComparer.OrdinalIgnoreCase));
        ReferencedPaths =
        [
            .. elements["ProjectReference"]
                .Select(Include)
                .Where(include => include.Length > 0)
                .Select(include => Path.GetFullPath(Path.Combine(Folder, include.Replace('\\', '/'))))
        ];
        PackageReferences =
        [
            .. elements["PackageReference"]
                .Where(e => Include(e).Length > 0)
                .Select(e => new PackageReference(
                    Include(e),
                    (string?)e.Attribute("Version") ?? e.Elements().FirstOrDefault(c => c.Name.LocalName == "Version")?.Value,
                    LineOf(e),
                    e.AncestorsAndSelf().Any(a => a.Attribute("Condition") is not null)))
        ];
        TargetFrameworks =
        [
            .. from name in (string[])["TargetFramework", "TargetFrameworks", "TargetFrameworkVersion"]
               from element in elements[name]
               from framework in element.Value.Split(
                   ';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
               select new TargetFramework(framework, LineOf(element))
        ];
    }

    public SourceFile File { get; }

    public string Folder { get; }

    public bool IsWeb { get; }

    public bool IsTest { get; }

    public IReadOnlyList<string> ReferencedPaths { get; }

    public IReadOnlyList<PackageReference> PackageReferences { get; }

    /// <summary>Empty when they are set somewhere else, such as in Directory.Build.props.</summary>
    public IReadOnlyList<TargetFramework> TargetFrameworks { get; }

    /// <summary>Null when the text is not valid XML.</summary>
    public static DotNetProject? TryParse(SourceFile file, string text)
    {
        try
        {
            return new DotNetProject(file, XElement.Parse(text, LoadOptions.SetLineInfo));
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public bool Contains(SourceFile file) =>
        file.FullPath.StartsWith(Folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static int LineOf(IXmlLineInfo element) => element.LineNumber;

    private static string Include(XElement element) => (string?)element.Attribute("Include") ?? "";
}
