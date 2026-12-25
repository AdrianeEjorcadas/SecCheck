using SecCheck.Rules;

namespace SecCheck.Scanning;

public static class Scanner
{
    public static ScanResult Scan(string root, IReadOnlyList<IRule> rules)
    {
        var context = new ScanContext(root);
        NoteUnsupportedProjects(context);

        var findings = new List<Finding>();
        foreach (var rule in rules)
        {
            try
            {
                findings.AddRange(rule.Check(context));
            }
            catch (Exception e)
            {
                // One broken rule must not hide the others. Only the type, because a message can quote scanned text.
                context.AddFailure($"Rule {rule.Info.Id} stopped with {e.GetType().Name}");
            }
        }

        var sorted = findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Rule.Id, StringComparer.Ordinal)
            .ThenBy(f => f.File.RelativePath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Line);
        var (reported, ignored) = IgnoreFile.Load(context).Apply(sorted, context);

        return new ScanResult(
            context.Root,
            context.Git.FindRepository(context.Root),
            context.Files.Count,
            reported,
            ignored,
            [.. context.Gaps.OrderByDescending(g => g.IsFailure)]);
    }

    private static void NoteUnsupportedProjects(ScanContext context)
    {
        if (context.Projects.Count == 0)
            context.AddLimit("No .csproj was found, so there may be no .NET code to check here");
        foreach (var file in context.Files.Where(f => f.Name.Equals("angular.json", StringComparison.OrdinalIgnoreCase)))
            context.AddLimit($"{file.RelativePath}: the code of this Angular app was only checked for known token formats");
    }
}
