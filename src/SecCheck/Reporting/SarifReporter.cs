using System.Reflection;
using System.Text.Encodings.Web;
using System.Text.Json;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

/// <summary>
/// SARIF 2.1.0, the format that GitHub code scanning and editors read. Ignored findings are left out: GitHub does not
/// document support for SARIF suppressions, so they could come back as open alerts.
/// </summary>
public sealed class SarifReporter : IReporter
{
    private const string RootId = "%SRCROOT%";

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public void Write(ScanResult result, TextWriter output)
    {
        var run = new
        {
            Tool = new
            {
                Driver = new
                {
                    Name = "SecCheck",
                    SemanticVersion = typeof(SarifReporter).Assembly
                        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion,
                    Rules = RuleSet.All.Select(rule => Describe(rule.Info))
                }
            },
            Invocations = new[]
            {
                new
                {
                    ExecutionSuccessful = result.IsComplete,
                    ToolExecutionNotifications = result.Gaps.Select(gap => new
                    {
                        Level = gap.IsFailure ? "error" : "note",
                        Message = Message(gap.Message)
                    })
                }
            },
            // Without the real folder, because that contains the name of whoever ran the scan.
            OriginalUriBaseIds = new Dictionary<string, object>
            {
                [RootId] = new { Description = Message("The root of the repository") }
            },
            ColumnKind = "utf16CodeUnits",
            Results = result.Findings.Select(finding => Describe(finding, result.RepositoryRoot ?? result.Root))
        };

        output.WriteLine(JsonSerializer.Serialize(
            new Dictionary<string, object>
            {
                ["$schema"] =
                    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
                ["version"] = "2.1.0",
                ["runs"] = new[] { run }
            },
            Options));
    }

    private static object Describe(RuleInfo rule) => new
    {
        rule.Id,
        ShortDescription = Message(rule.Title),
        FullDescription = Message(rule.Why),
        Help = Message(rule.Fix)
    };

    private static object Describe(Finding finding, string root) => new
    {
        RuleId = finding.Rule.Id,
        Level = LevelOf(finding.Severity),
        Message = Message(finding.Message),
        Locations = new[]
        {
            new
            {
                PhysicalLocation = new
                {
                    ArtifactLocation = new { Uri = RelativeUri(root, finding.File.FullPath), UriBaseId = RootId },
                    // GitHub needs a line, also for a finding about the whole file.
                    Region = new { StartLine = finding.Line ?? 1 }
                }
            }
        },
        Properties = new { Severity = finding.Severity.ToString().ToLowerInvariant(), finding.Subject }
    };

    /// <summary>
    /// Set per finding. GitHub's own critical/high scale belongs to a rule, and one rule here can have both High and Low
    /// findings.
    /// </summary>
    private static string LevelOf(Severity severity) => severity switch
    {
        Severity.Critical or Severity.High => "error",
        Severity.Medium => "warning",
        _ => "note"
    };

    private static string RelativeUri(string root, string path) => string.Join(
        '/', Path.GetRelativePath(root, path).Replace('\\', '/').Split('/').Select(Uri.EscapeDataString));

    /// <summary>
    /// In SARIF, "{0}" is a placeholder and "[text](address)" is a link. Routes such as "{id:guid}" come from the scanned
    /// project, so the braces are doubled, as the standard asks (3.11.5), and a link is broken up (3.11.6).
    /// </summary>
    private static object Message(string text) => new
    {
        Text = text.Replace("{", "{{").Replace("}", "}}").Replace("](", "] (")
    };
}
