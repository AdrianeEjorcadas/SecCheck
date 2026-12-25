using System.Text.Json;
using NuGet.Versioning;
using SecCheck.Online;

namespace SecCheck.Rules.Dependencies;

/// <param name="Id">Such as GHSA-5crp-9r3c-p9vr.</param>
internal sealed record Advisory(string Id, string Address, Severity Severity, VersionRange Affected);

/// <summary>
/// Every known vulnerability on nuget.org. The whole list is downloaded and compared here, so nobody learns which
/// packages a project uses. https://learn.microsoft.com/nuget/api/vulnerability-info
/// </summary>
internal sealed class NuGetAdvisories
{
    public const string ServiceAddress = "https://api.nuget.org/v3/index.json";

    private readonly ILookup<string, Advisory> _byPackage;

    private NuGetAdvisories(IEnumerable<(string Package, Advisory Advisory)> advisories) =>
        _byPackage = advisories.Distinct()
            .ToLookup(a => a.Package, a => a.Advisory, StringComparer.OrdinalIgnoreCase);

    public static NuGetAdvisories Download(IOnlineData online)
    {
        using var service = JsonDocument.Parse(online.Download(ServiceAddress));
        var list = service.RootElement.GetProperty("resources").EnumerateArray()
            .First(resource => resource.GetProperty("@type").GetString()!
                .StartsWith("VulnerabilityInfo/", StringComparison.Ordinal))
            .GetProperty("@id").GetString()!;

        // A large list that rarely changes, and a small one with what is new since then.
        using var pages = JsonDocument.Parse(online.Download(list));
        return new NuGetAdvisories(
            [.. pages.RootElement.EnumerateArray().SelectMany(page => ReadPage(online, page.GetProperty("@id").GetString()!))]);
    }

    public IEnumerable<Advisory> For(string package, NuGetVersion version) =>
        _byPackage[package].Where(advisory => advisory.Affected.Satisfies(version));

    private static List<(string, Advisory)> ReadPage(IOnlineData online, string address)
    {
        using var page = JsonDocument.Parse(online.Download(address));
        return
        [
            .. from package in page.RootElement.EnumerateObject()
               from advisory in package.Value.EnumerateArray()
               let url = advisory.GetProperty("url").GetString()!
               select (package.Name.ToLowerInvariant(), new Advisory(
                   url.TrimEnd('/').Split('/')[^1],
                   url,
                   SeverityOf(advisory.GetProperty("severity").GetInt32()),
                   VersionRange.Parse(advisory.GetProperty("versions").GetString()!)))
        ];
    }

    private static Severity SeverityOf(int level) => level switch
    {
        0 => Severity.Low,
        1 => Severity.Medium, // Called "moderate" there.
        3 => Severity.Critical,
        _ => Severity.High
    };
}
