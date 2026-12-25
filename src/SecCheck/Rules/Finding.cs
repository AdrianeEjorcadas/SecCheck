using SecCheck.Scanning;

namespace SecCheck.Rules;

/// <summary>What a rule looks for, and the advice that is the same for each of its findings.</summary>
public sealed record RuleInfo(string Id, string Title, string Why, string Fix);

/// <summary>
/// One problem in one place. <paramref name="Message"/> must never contain the value of a secret, because it ends up
/// in reports that people share.
/// </summary>
/// <param name="Line">Counted from 1, or null when the finding is about the whole file.</param>
public sealed record Finding(RuleInfo Rule, Severity Severity, SourceFile File, int? Line, string Message);
