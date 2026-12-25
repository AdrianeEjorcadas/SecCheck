using SecCheck.Rules;

namespace SecCheck.Scanning;

/// <param name="RepositoryRoot">Can be above <paramref name="Root"/>. Null when the scanned folder is not in git.</param>
/// <param name="Findings">Without the ignored ones, so that only these decide the exit code.</param>
public sealed record ScanResult(
    string Root,
    string? RepositoryRoot,
    int FileCount,
    IReadOnlyList<Finding> Findings,
    IReadOnlyList<IgnoredFinding> Ignored,
    IReadOnlyList<Gap> Gaps)
{
    public bool IsComplete => !Gaps.Any(g => g.IsFailure);

    /// <summary>
    /// 0 when nothing reaches <paramref name="failOn"/>, 1 when something does, 2 when the scan is incomplete.
    /// Incomplete wins, because its findings may not be all of them.
    /// </summary>
    public int ExitCode(Severity? failOn) =>
        !IsComplete ? 2 : Findings.Any(f => f.Severity >= failOn) ? 1 : 0;
}
