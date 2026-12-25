using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

public sealed class ConsoleReporter(bool useColour) : IReporter
{
    public void Write(ScanResult result, TextWriter output)
    {
        output.WriteLine($"SecCheck: {Clean(result.Root)} ({result.FileCount} files)");

        // The advice is the same for each finding of a rule, so it is shown once per group.
        foreach (var group in result.Findings.GroupBy(f => (f.Severity, f.Rule)))
        {
            var (severity, rule) = group.Key;
            output.WriteLine();
            output.WriteLine($"{Colour(severity)} {rule.Id} {rule.Title}");
            foreach (var finding in group)
            {
                output.WriteLine($"  {Clean(Location(finding))}  {Clean(finding.Subject)}");
                output.WriteLine($"    {Clean(finding.Message)}");
            }

            output.WriteLine($"  Why: {rule.Why}");
            output.WriteLine($"  Fix: {rule.Fix}");
        }

        if (result.Ignored.Count > 0)
        {
            output.WriteLine();
            output.WriteLine($"Ignored by {IgnoreFile.FileName}");
        }

        foreach (var (finding, reason) in result.Ignored)
        {
            output.WriteLine(
                $"  {Colour(finding.Severity)} {finding.Rule.Id} {Clean(Location(finding))}  {Clean(finding.Subject)}");
            output.WriteLine($"    Reason: {Clean(reason)}");
        }

        output.WriteLine();
        output.WriteLine("Not checked");
        foreach (var gap in result.Gaps)
            output.WriteLine($"  {(gap.IsFailure ? "[FAILED] " : "")}{Clean(gap.Message)}");
        foreach (var topic in RuleSet.NotCovered)
            output.WriteLine($"  {topic}");

        output.WriteLine();
        output.WriteLine(Summary(result));
    }

    private static string Summary(ScanResult result)
    {
        var counts = Enum.GetValues<Severity>()
            .Reverse()
            .Select(s => (Severity: s, Count: result.Findings.Count(f => f.Severity == s)))
            .Where(c => c.Count > 0)
            .Select(c => $"{c.Count} {c.Severity.ToString().ToLowerInvariant()}")
            .ToList();
        var summary = counts.Count > 0
            ? $"Found: {string.Join(", ", counts)}."
            : "No findings. This does not prove that the app is secure.";
        if (result.Ignored.Count > 0)
            summary += $" Ignored: {result.Ignored.Count}.";
        return result.IsComplete ? summary : $"{summary} The scan is INCOMPLETE, see the [FAILED] lines.";
    }

    private static string Location(Finding finding) =>
        finding.Line is { } line ? $"{finding.File.RelativePath}:{line}" : finding.File.RelativePath;

    private string Colour(Severity severity)
    {
        var label = $"[{severity.ToString().ToUpperInvariant()}]";
        if (!useColour)
            return label;

        var code = severity switch
        {
            Severity.Critical => "1;31",
            Severity.High => "31",
            Severity.Medium => "33",
            _ => "36"
        };
        return $"\e[{code}m{label}\e[0m";
    }

    /// <summary>File names and routes come from the scanned project, and could contain terminal control codes.</summary>
    private static string Clean(string text) =>
        string.Concat(text.Select(c => char.IsControl(c) ? '?' : c));
}
