using System.Text.RegularExpressions;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

public sealed partial class DiagnosticEndpointRule : IRule
{
    private static readonly HashSet<string> Words = new(StringComparer.OrdinalIgnoreCase)
    {
        "env", "environment", "debug", "diagnostic", "diagnostics", "config", "configuration"
    };

    public RuleInfo Info { get; } = new(
        "AUTH004",
        "Public diagnostic endpoint",
        "These endpoints often show settings, host names or which secrets are set. That tells an attacker where to look.",
        "Delete it, or require an administrator role. A health check for a hosting provider only needs to answer with "
            + "up or down.");

    public IEnumerable<Finding> Check(ScanContext context) =>
        from endpoint in EndpointFinder.Find(context)
        where endpoint.Access is Access.Public or Access.Undecided or Access.AuthorizeIgnored
        where IsDiagnostic(endpoint)
        select new Finding(
            Info, Severity.High, endpoint.File.File, endpoint.Line, endpoint.FullName,
            $"{endpoint.Description} looks like a diagnostic endpoint, and everyone can call it");

    private static bool IsDiagnostic(Endpoint endpoint)
    {
        string[] names = [endpoint.LastSegment, endpoint.Method, SyntaxHelpers.WithoutSuffix(endpoint.Controller, "Controller")];

        // "test" only as the whole name, because "test-results" can be a normal feature.
        return names.Any(name => name.Equals("test", StringComparison.OrdinalIgnoreCase)
            || Word().Matches(name).Any(word => Words.Contains(word.Value)));
    }

    [GeneratedRegex("[A-Z]?[a-z]+|[A-Z]+(?![a-z])")]
    private static partial Regex Word();
}
