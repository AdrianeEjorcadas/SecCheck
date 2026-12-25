using SecCheck.Rules.Auth;
using SecCheck.Rules.Secrets;

namespace SecCheck.Rules;

public static class RuleSet
{
    /// <summary>Every rule that a scan runs. A new rule is a new class and one line here.</summary>
    public static IReadOnlyList<IRule> All { get; } =
    [
        new AppSettingsSecretRule(),
        new KnownTokenRule(),
        new HardcodedSecretRule(),
        new EnvFileRule(),
        new MissingAuthorizationRule(),
        new JwtValidationRule(),
        new OpenCorsRule(),
        new DiagnosticEndpointRule()
    ];

    /// <summary>Shown in every report, so that "no findings" is not read as "secure".</summary>
    public static IReadOnlyList<string> NotCovered { get; } =
    [
        "Git history: a secret that was committed and later deleted",
        "Vulnerable NuGet and npm packages",
        "Passwords in YAML, Docker and other config files, unless they have a known token format",
        "Minimal API endpoints (MapGet, MapPost and similar)",
        "SQL injection and command injection",
        "Angular code",
        "Logic flaws, such as user B reading user A's record"
    ];
}
