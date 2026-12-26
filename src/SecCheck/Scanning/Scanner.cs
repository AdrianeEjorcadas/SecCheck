using System.Runtime.ExceptionServices;
using SecCheck.Rules;

namespace SecCheck.Scanning;

public static class Scanner
{
    /// <summary>A usual thread has 1 to 8 MB. The C# parser needs more for the long chains in generated code.</summary>
    private const int StackSize = 64 * 1024 * 1024;

    public static ScanResult Scan(string root, IReadOnlyList<IRule> rules, params IReadOnlyList<IScanObserver> observers)
    {
        ScanResult? result = null;
        ExceptionDispatchInfo? error = null;
        var thread = new Thread(
            () =>
            {
                try
                {
                    result = ScanHere(root, rules, observers);
                }
                catch (Exception e)
                {
                    error = ExceptionDispatchInfo.Capture(e); // Nobody could catch it on this thread.
                }
            },
            StackSize);
        thread.Start();
        thread.Join();
        error?.Throw();
        return result!;
    }

    private static ScanResult ScanHere(string root, IReadOnlyList<IRule> rules, IReadOnlyList<IScanObserver> observers)
    {
        var context = new ScanContext(root, observers);
        NoteUnsupportedProjects(context);

        var findings = new List<Finding>();
        foreach (var (index, rule) in rules.Index())
        {
            context.Tell(observer => observer.Checking(rule.Info, index + 1, rules.Count));
            var before = findings.Count;
            try
            {
                findings.AddRange(rule.Check(context));
                context.Tell(observer => observer.Checked(rule.Info, findings.Count - before));
            }
            catch (Exception e)
            {
                // One broken rule must not hide the others. Only the type, because a message can quote scanned text.
                context.AddFailure($"Rule {rule.Info.Id} stopped with {e.GetType().Name}");
                context.Tell(observer => observer.Crashed(e));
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
    }
}
