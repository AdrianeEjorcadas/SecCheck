using SecCheck.Online;

namespace SecCheck.Tests;

/// <summary>Small copies of the real lists, in the same format, so that no test needs the internet.</summary>
public sealed class SavedData : IOnlineData
{
    /// <summary>What the last scan sent to npm.</summary>
    public string? SentToNpm { get; private set; }

    /// <summary>The "vulnerabilities" that npm answers with.</summary>
    public string NpmAnswer { get; init; } = "";

    public string AuditNpm(string packageLock)
    {
        SentToNpm = packageLock;
        return $$"""{ "auditReportVersion": 2, "vulnerabilities": { {{NpmAnswer}} } }""";
    }

    public string Download(string address) => address switch
    {
        "https://api.nuget.org/v3/index.json" => """
            { "resources": [
              { "@id": "https://other", "@type": "SearchQueryService" },
              { "@id": "https://list", "@type": "VulnerabilityInfo/6.7.0" } ] }
            """,
        "https://list" => """[ { "@name": "base", "@id": "https://base" }, { "@name": "update", "@id": "https://update" } ]""",
        "https://base" => """
            {
              "bad.package": [ { "url": "https://github.com/advisories/GHSA-bad", "severity": 2, "versions": "(, 1.5.0)" } ],
              "worse.package": [ { "url": "https://github.com/advisories/GHSA-worse", "severity": 3, "versions": "[2.0.0, 3.0.0]" } ],
              "system.old": [ { "url": "https://github.com/advisories/GHSA-old", "severity": 2, "versions": "(, 4.3.4)" } ],
              "hopeless.package": [ { "url": "https://github.com/advisories/GHSA-none", "severity": 0, "versions": "[1.0.0, )" } ]
            }
            """,
        "https://update" => """
            { "bad.package": [ { "url": "https://github.com/advisories/GHSA-new", "severity": 1, "versions": "[1.4.0, 1.6.0)" } ] }
            """,
        "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json" => """
            { "releases-index": [
              { "channel-version": "12.0", "release-type": "lts", "support-phase": "preview", "eol-date": null },
              { "channel-version": "11.0", "release-type": "sts", "support-phase": "active", "eol-date": "2028-11-14" },
              { "channel-version": "10.0", "release-type": "lts", "support-phase": "active", "eol-date": "2028-11-14" },
              { "channel-version": "9.0", "release-type": "sts", "support-phase": "eol", "eol-date": "2026-11-10" },
              { "channel-version": "3.1", "release-type": "lts", "support-phase": "eol", "eol-date": "2022-12-13" } ] }
            """,
        "https://endoflife.date/api/angular.json" => """
            [
              { "cycle": "23", "releaseDate": "2027-06-01", "eol": false },
              { "cycle": "22", "releaseDate": "2026-06-03", "eol": "2028-06-30" },
              { "cycle": "21", "releaseDate": "2025-11-19", "eol": "2027-06-30" },
              { "cycle": "20", "releaseDate": "2025-05-28", "eol": "2026-11-28" } ]
            """,
        _ => throw new InvalidOperationException($"No saved copy of {address}")
    };
}

public sealed class NoConnection : IOnlineData
{
    public string Download(string address) => throw new OnlineDataException($"Could not download {address}");

    public string AuditNpm(string packageLock) => throw new OnlineDataException("npm is not installed");
}
