using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class EnvFileRule : IRule
{
    public RuleInfo Info { get; } = new(
        "SEC004",
        ".env file not kept out of git",
        "These files usually hold real credentials, and one \"git add .\" is enough to publish them.",
        "Add its name to the .gitignore in the root of the repository. If git already tracks the file, also run "
            + "\"git rm --cached <file>\" and change every secret in it.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.EnvFiles)
        {
            switch (context.Git.StatusOf(file))
            {
                case GitStatus.Tracked:
                    yield return new Finding(
                        Info, Severity.Critical, file, null, file.Name, "Git tracks this file. Its contents were not read");
                    break;
                case GitStatus.Untracked:
                    yield return new Finding(
                        Info, Severity.Medium, file, null, file.Name, "Git does not ignore this file. Its contents were not read");
                    break;
                case GitStatus.Unknown:
                    context.AddFailure($"Git could not say whether {file.RelativePath} is tracked");
                    break;
            }
        }
    }
}
