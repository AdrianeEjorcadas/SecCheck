using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class KnownTokenRule : IRule
{
    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".props", ".targets", ".json", ".xml", ".config", ".yml", ".yaml", ".toml", ".ini",
        ".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".html", ".cshtml", ".razor", ".sql", ".http", ".rest",
        ".ps1", ".sh", ".cmd", ".bat", ".md", ".txt", ".pem", ".key", ".npmrc", ".example", ".sample", ".template"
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

            foreach (var (name, position) in TokenFormats.Find(text))
            {
                var (severity, exposure) = Exposure.Of(file, context);
                var line = text.AsSpan(0, position).Count('\n') + 1;
                yield return new Finding(Info, severity, file, line, name, $"Looks like a {name}, and {exposure}");
            }
        }
    }

    private static bool IsText(SourceFile file) =>
        Extensions.Contains(Path.GetExtension(file.Name))
        || file.Name.StartsWith("Dockerfile", StringComparison.OrdinalIgnoreCase);
}
