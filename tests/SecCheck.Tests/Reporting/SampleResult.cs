using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Reporting;

/// <summary>Results made by hand, because Windows does not allow some file names that a report must survive.</summary>
internal static class SampleResult
{
    public static readonly RuleInfo Rule = new("TEST001", "Test title", "Test why", "Test fix");

    public static Finding Finding(
        string file = "App/C.cs", string subject = "C.Get", string message = "Found", Severity severity = Severity.High,
        int? line = 3) =>
        new(Rule, severity, new SourceFile(Path.Combine(Path.GetTempPath(), "sample", file), file), line, subject, message);

    public static ScanResult With(params Finding[] findings) =>
        new(Path.Combine(Path.GetTempPath(), "sample"), null, 1, findings, [], []);
}
