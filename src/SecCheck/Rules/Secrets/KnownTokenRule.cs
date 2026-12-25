using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class KnownTokenRule : IRule
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".props", ".targets", ".json", ".xml", ".config", ".yml", ".yaml", ".toml", ".ini",
        ".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".html", ".cshtml", ".razor", ".sql", ".http", ".rest",
        ".ps1", ".sh", ".cmd", ".bat", ".md", ".txt", ".pem", ".key", ".npmrc", ".example", ".sample", ".template",
        ".env" // Only templates such as example.env get here. The others are never opened.
    };

    public RuleInfo Info { get; } = new(
        "SEC002",
        "Known token or private key",
        "The format shows that this is a real credential. Bots search public repositories for these within minutes.",
        "Revoke it at its provider and create a new one. Keep the new one in user secrets, an environment variable or "
            + "a secret manager.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.Files.Where(IsText))
        {
            if (context.ReadText(file) is not { } text)
                continue;

            foreach (var secret in Find(text))
            {
                var (severity, exposure) = Exposure.Of(file, context);
                yield return new Finding(
                    Info, severity, file, secret.Line, secret.Subject, $"{secret.Description}, and {exposure}");
            }
        }
    }

    public static IEnumerable<FoundSecret> Find(string text) =>
        from token in TokenFormats.Find(text)
        let line = text.AsSpan(0, token.Position).Count('\n') + 1
        select new FoundSecret(token.Name, $"Looks like a {token.Name}", line, token.Value);

    public static bool IsText(SourceFile file) =>
        Extensions.Contains(Path.GetExtension(file.Name))
        || file.Name.StartsWith("Dockerfile", StringComparison.OrdinalIgnoreCase);
}
