using System.Xml;
using System.Xml.Linq;

namespace SecCheck.Scanning;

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
    }

    public SourceFile File { get; }

    public string Folder { get; }

    public bool IsWeb { get; }

    public bool IsTest { get; }

    public IReadOnlyList<string> ReferencedPaths { get; }

    /// <summary>Null when the text is not valid XML.</summary>
    public static DotNetProject? TryParse(SourceFile file, string text)
    {
        try
        {
            return new DotNetProject(file, XElement.Parse(text));
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public bool Contains(SourceFile file) =>
        file.FullPath.StartsWith(Folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static string Include(XElement element) => (string?)element.Attribute("Include") ?? "";
}
