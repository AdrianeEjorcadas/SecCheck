using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

/// <summary>How far a secret has spread. Git history keeps a tracked secret even after it is deleted.</summary>
public static class Exposure
{
    public static (Severity Severity, string Description) Of(SourceFile file, ScanContext context)
    {
        switch (context.Git.StatusOf(file))
        {
            case GitStatus.Tracked:
                return (Severity.Critical, "git tracks this file");
            case GitStatus.Untracked:
                return (Severity.Medium, "git does not track this file yet, but does not ignore it either");
            case GitStatus.Ignored:
                return (Severity.Medium, "git ignores this file, so it is only on this computer");
            case GitStatus.NoRepository:
                return (Severity.High, "this folder is not a git repository");
            default:
                context.AddFailure($"Git could not say whether {file.RelativePath} is tracked");
                return (Severity.High, "it is unknown whether git tracks this file");
        }
    }
}
