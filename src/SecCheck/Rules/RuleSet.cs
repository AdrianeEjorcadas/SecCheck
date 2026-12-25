using SecCheck.Online;
using SecCheck.Rules.Auth;
using SecCheck.Rules.Browser;
using SecCheck.Rules.Dependencies;
using SecCheck.Rules.Injection;
using SecCheck.Rules.Secrets;

namespace SecCheck.Rules;

public static class RuleSet
{
    /// <summary>Every rule, without network access. The rules that need it then only say that they did not run.</summary>
    public static IReadOnlyList<IRule> All { get; } = Create(online: null);

    /// <summary>Every rule that a scan runs. A new rule is a new class and one line here.</summary>
    public static IReadOnlyList<IRule> Create(IOnlineData? online, bool withHistory = true) =>
    [
        new AppSettingsSecretRule(),
        new KnownTokenRule(),
        new HardcodedSecretRule(),
        new EnvFileRule(),
        new HistorySecretRule(withHistory),
        new MissingAuthorizationRule(),
        new JwtValidationRule(),
        new OpenCorsRule(),
        new DiagnosticEndpointRule(),
        new TokenStorageRule(),
        new TokenInterceptorRule(),
        new SqlInjectionRule(),
        new CommandInjectionRule(),
        new UnsafeHtmlRule(),
        new VulnerablePackageRule(online, FrameworkPackages.OfThisComputer()),
        new UnsupportedFrameworkRule(online, TimeProvider.System),
        new VulnerableNpmPackageRule(online),
        new UnsupportedAngularRule(online, TimeProvider.System)
    ];

    /// <summary>Shown in every report, so that "no findings" is not read as "secure".</summary>
    public static IReadOnlyList<string> NotCovered { get; } =
    [
        "Git history: deleted branches, older stashes and commit messages",
        "Passwords in YAML, Docker and other config files, unless they have a known token format",
        "SQL and commands that are built with StringBuilder or across several methods",
        "Unsafe file paths, redirects and deserialization",
        "Login tokens in cookies that a script can read",
        "JavaScript files, and scripts inside HTML files",
        "Logic flaws, such as user B reading user A's record"
    ];
}
