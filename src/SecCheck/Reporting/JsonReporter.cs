using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

public sealed class JsonReporter : IReporter
{
    /// <summary>Raise this when a field is renamed or removed, so that scripts can notice.</summary>
    private const int SchemaVersion = 1;

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping // Readable quotes. The file is never put in a web page.
    };

    public void Write(ScanResult result, TextWriter output) => output.WriteLine(JsonSerializer.Serialize(
        new
        {
            SchemaVersion,
            result.Root,
            result.FileCount,
            result.IsComplete,
            Findings = result.Findings.Select(Describe),
            Ignored = result.Ignored.Select(i => new { i.Reason, Finding = Describe(i.Finding) }),
            Gaps = result.Gaps,
            RuleSet.NotCovered
        },
        Options));

    private static object Describe(Finding finding) => new
    {
        RuleId = finding.Rule.Id,
        finding.Rule.Title,
        finding.Severity,
        File = finding.File.RelativePath,
        finding.Line,
        finding.Subject,
        finding.Message,
        finding.Rule.Why,
        finding.Rule.Fix
    };
}
