using SecCheck.Online;
using SecCheck.Rules.Auth;
using SecCheck.Rules.Dependencies;
using SecCheck.Rules.Injection;
using SecCheck.Rules.Secrets;

namespace SecCheck.Rules;

public static class RuleSet
{
    /// <summary>Every rule, without network access. The rules that need it then only say that they did not run.</summary>
    public static IReadOnlyList<IRule> All { get; } = Create(online: null);

    /// <summary>Every rule that a scan runs. A new rule is a new class and one line here.</summary>
    public static IReadOnlyList<IRule> Create(IOnlineData? online) =>
    [
        new AppSettingsSecretRule(),
        new KnownTokenRule(),
        new HardcodedSecretRule(),
        new EnvFileRule(),
        new MissingAuthorizationRule(),
        new JwtValidationRule(),
        new OpenCorsRule(),
        new DiagnosticEndpointRule(),
        new SqlInjectionRule(),
        new CommandInjectionRule(),
        new VulnerablePackageRule(online, FrameworkPackages.OfThisComputer()),
        new UnsupportedFrameworkRule(online, TimeProvider.System),
        new VulnerableNpmPackageRule(online),
        new UnsupportedAngularRule(online, TimeProvider.System)
    ];

    /// <summary>Shown in every report, so that "no findings" is not read as "secure".</summary>
    public static IReadOnlyList<string> NotCovered { get; } =
    [
        "Git history: a secret that was committed and later deleted",
        "Passwords in YAML, Docker and other config files, unless they have a known token format",
        "Minimal API endpoints (MapGet, MapPost and similar)",
        "SQL and commands that are built with StringBuilder or across several methods",
        "Unsafe file paths, redirects and deserialization",
        "Angular code",
        "Logic flaws, such as user B reading user A's record"
    ];
}
