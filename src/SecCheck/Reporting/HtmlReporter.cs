using System.Globalization;
using System.Net;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

/// <summary>
/// One file without scripts or links to other files. File names, routes and reasons come from the scanned project, so
/// all text goes through <see cref="Encode"/>. The content security policy is the second barrier, if one is forgotten.
/// </summary>
public sealed class HtmlReporter(DateTimeOffset scannedAt) : IReporter
{
    private const string Style = """
        :root {
          color-scheme: light dark;
          --page: #ffffff; --card: #f6f7f9; --line: #d5d9e0; --text: #1b1f27; --muted: #525a69;
          --critical: #8c1024; --high: #b42318; --medium: #8a5300; --low: #1f5c99;
        }
        @media (prefers-color-scheme: dark) {
          :root {
            --page: #14171c; --card: #1d2128; --line: #363c47; --text: #e8eaee; --muted: #a9b1bf;
            --critical: #ff9aa8; --high: #ff9c8f; --medium: #f0bd6a; --low: #8fc2f5;
          }
        }
        * { box-sizing: border-box; }
        body {
          margin: 0 auto; max-width: 60rem; padding: 2rem 1rem 4rem;
          background: var(--page); color: var(--text); font: 1rem/1.5 system-ui, sans-serif;
        }
        h1 { margin: 0; font-size: 1.5rem; }
        h2 { margin: 2.5rem 0 .75rem; font-size: 1.2rem; }
        h3 { margin: 0; font-size: 1.05rem; }
        p { margin: .5rem 0; max-width: 70ch; }
        code { font: .9em/1.5 ui-monospace, Consolas, monospace; }
        code, li, p { overflow-wrap: anywhere; }
        ul { margin: .5rem 0; padding-left: 1.25rem; }
        li { margin: .5rem 0; }
        .muted { color: var(--muted); }
        .counts { display: flex; flex-wrap: wrap; gap: .5rem 1.5rem; margin: 1.25rem 0; padding: 0; list-style: none; }
        .counts li { margin: 0; }
        .counts b { font-size: 1.5rem; }
        .rule { margin: 1rem 0; padding: 1rem; border: 1px solid var(--line); border-radius: .5rem; background: var(--card); }
        .rule > ul { padding: 0; list-style: none; }
        .rule > ul > li { padding-top: .5rem; border-top: 1px solid var(--line); }
        .incomplete { padding: .75rem 1rem; border: 2px solid var(--high); border-radius: .5rem; }
        .critical { color: var(--critical); } .high { color: var(--high); }
        .medium { color: var(--medium); } .low { color: var(--low); }
        @media print { .rule { break-inside: avoid; } }
        """;

    public void Write(ScanResult result, TextWriter output)
    {
        var project = Path.GetFileName(result.Root) is { Length: > 0 } name ? name : result.Root;
        output.WriteLine($"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
            <title>SecCheck: {Encode(project)}</title>
            <style>
            {Style}
            </style>
            </head>
            <body>
            <header>
            <h1>SecCheck: {Encode(project)}</h1>
            <p class="muted">{scannedAt.ToString("yyyy-MM-dd HH:mm zzz", CultureInfo.InvariantCulture)}, {result.FileCount} files in <code>{Encode(result.Root)}</code></p>
            </header>
            <main>
            """);

        WriteSummary(result, output);
        foreach (var severity in result.Findings.GroupBy(f => f.Severity))
            WriteSeverity(severity, output);
        WriteIgnored(result.Ignored, output);
        WriteNotChecked(result, output);

        output.WriteLine("</main>\n</body>\n</html>");
    }

    private static void WriteSummary(ScanResult result, TextWriter output)
    {
        if (!result.IsComplete)
        {
            output.WriteLine("<div class=\"incomplete\"><strong class=\"high\">This scan is incomplete.</strong><ul>");
            foreach (var gap in result.Gaps.Where(g => g.IsFailure))
                output.WriteLine($"<li>{Encode(gap.Message)}</li>");
            output.WriteLine("</ul></div>");
        }

        output.WriteLine("<ul class=\"counts\">");
        foreach (var severity in Enum.GetValues<Severity>().Reverse())
        {
            output.WriteLine(
                $"<li><b class=\"{CssClass(severity)}\">{result.Findings.Count(f => f.Severity == severity)}</b> {severity}</li>");
        }

        output.WriteLine($"<li><b>{result.Ignored.Count}</b> Ignored</li>\n</ul>");
        if (result.Findings.Count == 0)
            output.WriteLine("<p>No findings. This does not prove that the app is secure.</p>");
    }

    private static void WriteSeverity(IGrouping<Severity, Finding> severity, TextWriter output)
    {
        output.WriteLine($"<section>\n<h2 class=\"{CssClass(severity.Key)}\">{severity.Key}</h2>");
        foreach (var rule in severity.GroupBy(f => f.Rule))
        {
            output.WriteLine($"""
                <article class="rule">
                <h3>{Encode(rule.Key.Title)} <span class="muted">{Encode(rule.Key.Id)}</span></h3>
                <p><strong>Why:</strong> {Encode(rule.Key.Why)}</p>
                <p><strong>Fix:</strong> {Encode(rule.Key.Fix)}</p>
                <ul>
                """);
            foreach (var finding in rule)
                output.WriteLine($"<li><strong>{Encode(finding.Subject)}</strong><br>{Encode(finding.Message)}<br>{Location(finding)}</li>");
            output.WriteLine("</ul>\n</article>");
        }

        output.WriteLine("</section>");
    }

    private static void WriteIgnored(IReadOnlyList<IgnoredFinding> ignored, TextWriter output)
    {
        if (ignored.Count == 0)
            return;

        output.WriteLine($"<section>\n<h2>Ignored by {IgnoreFile.FileName}</h2>\n<ul>");
        foreach (var (finding, reason) in ignored)
        {
            output.WriteLine($"""
                <li><strong>{Encode(finding.Subject)}</strong>, <span class="{CssClass(finding.Severity)}">{finding.Severity}</span>, {Encode(finding.Rule.Title)} <span class="muted">{Encode(finding.Rule.Id)}</span><br>Reason: {Encode(reason)}<br>{Location(finding)}</li>
                """);
        }

        output.WriteLine("</ul>\n</section>");
    }

    private static void WriteNotChecked(ScanResult result, TextWriter output)
    {
        output.WriteLine("<section>\n<h2>Not checked</h2>\n<ul>");
        foreach (var message in result.Gaps.Where(g => !g.IsFailure).Select(g => g.Message).Concat(RuleSet.NotCovered))
            output.WriteLine($"<li>{Encode(message)}</li>");
        output.WriteLine("</ul>\n</section>");
    }

    private static string Location(Finding finding) =>
        $"<code class=\"muted\">{Encode(finding.File.RelativePath)}{(finding.Line is { } line ? $":{line}" : "")}</code>";

    private static string CssClass(Severity severity) => severity.ToString().ToLowerInvariant();

    private static string Encode(string text) => WebUtility.HtmlEncode(text);
}
