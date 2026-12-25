using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

public sealed class MissingAuthorizationRule : IRule
{
    // Compared without separators, with the last part of the route and with the method name.
    private static readonly HashSet<string> UsuallyPublic =
    [
        "login", "signin", "register", "signup", "forgotpassword", "resetpassword", "confirmemail", "verifyemail",
        "resendconfirmation", "resendconfirmationemail", "refresh", "refreshtoken", "health", "healthcheck", "ping"
    ];

    public RuleInfo Info { get; } = new(
        "AUTH001",
        "Endpoint without a decision about login",
        "ASP.NET Core leaves an endpoint open to everyone unless something says otherwise.",
        "Require a login everywhere with SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser()"
            + ".Build()), and mark only the public endpoints with [AllowAnonymous]. A forgotten attribute then closes "
            + "an endpoint instead of opening it.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var endpoint in EndpointFinder.Find(context))
        {
            if (Judge(endpoint) is var (severity, problem))
                yield return new Finding(
                    Info, severity, endpoint.File.File, endpoint.Line, endpoint.FullName,
                    $"{endpoint.Description} {problem}");
        }
    }

    private static (Severity, string)? Judge(Endpoint endpoint) => endpoint.Access switch
    {
        Access.AuthorizeIgnored =>
            (Severity.High, "has [Authorize], but [AllowAnonymous] on the controller switches it off"),
        Access.Undecided when endpoint.HasCommentedAuthorize =>
            (Severity.High, "is open to everyone, because its [Authorize] is commented out"),
        Access.Undecided when IsUsuallyPublic(endpoint) =>
            (Severity.Low, "is probably public on purpose. Add [AllowAnonymous] to show that"),
        Access.Undecided => (Severity.High, "is open to everyone"),
        _ => null
    };

    private static bool IsUsuallyPublic(Endpoint endpoint) =>
        UsuallyPublic.Contains(Normalize(endpoint.LastSegment))
        || UsuallyPublic.Contains(Normalize(SyntaxHelpers.WithoutSuffix(endpoint.Method, "Async")));

    private static string Normalize(string name) => string.Concat(name.Where(char.IsLetter)).ToLowerInvariant();
}
