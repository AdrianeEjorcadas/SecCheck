using System.Text.RegularExpressions;

namespace SecCheck.Rules.Secrets;

/// <summary>Secrets that are recognisable from their format alone, whatever they are called.</summary>
public static partial class TokenFormats
{
    private const int Timeout = 2000;

    private static readonly (string Name, Regex Pattern)[] Formats =
    [
        ("private key", PrivateKey()),
        ("AWS access key", Aws()),
        ("GitHub token", GitHub()),
        ("Slack token", Slack()),
        ("Stripe live key", Stripe()),
        ("Google API key", Google()),
        ("SendGrid key", SendGrid()),
        ("Anthropic API key", Anthropic()),
        ("OpenAI API key", OpenAi()),
        ("npm token", Npm())
    ];

    private const string EndOfKey = "-----END";

    public static IEnumerable<(string Name, int Position, string Value)> Find(string text) =>
        from format in Formats
        from match in format.Pattern.Matches(text)
        where !match.Value.EndsWith("EXAMPLE", StringComparison.Ordinal) // Used in the AWS documentation.
        select (format.Name, match.Index, ValueAt(text, match));

    /// <summary>The start of a private key is the same in many keys, so its value goes up to the end.</summary>
    private static string ValueAt(string text, Match match)
    {
        if (!match.Value.StartsWith("-----BEGIN", StringComparison.Ordinal))
            return match.Value;

        var end = text.IndexOf(EndOfKey, match.Index, StringComparison.Ordinal);
        return string.Concat(text[match.Index..(end < 0 ? text.Length : end)].Where(char.IsLetterOrDigit));
    }

    public static bool IsMatch(string text) => Find(text).Any();

    // The header alone is not a leak. Code that reads keys contains it too.
    [GeneratedRegex(
        """-----BEGIN ([A-Z]+ )?PRIVATE KEY-----(\s|\\r|\\n|["+])*[A-Za-z0-9+/=]{20}""", RegexOptions.None, Timeout)]
    private static partial Regex PrivateKey();

    [GeneratedRegex("""\b(AKIA|ASIA)[0-9A-Z]{16}\b""", RegexOptions.None, Timeout)]
    private static partial Regex Aws();

    [GeneratedRegex("""\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})""", RegexOptions.None, Timeout)]
    private static partial Regex GitHub();

    [GeneratedRegex("""\bxox[abprs]-[A-Za-z0-9-]{20,}""", RegexOptions.None, Timeout)]
    private static partial Regex Slack();

    [GeneratedRegex("""\b[sr]k_live_[A-Za-z0-9]{20,}""", RegexOptions.None, Timeout)]
    private static partial Regex Stripe();

    [GeneratedRegex("""\bAIza[A-Za-z0-9_-]{35}""", RegexOptions.None, Timeout)]
    private static partial Regex Google();

    [GeneratedRegex("""\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}""", RegexOptions.None, Timeout)]
    private static partial Regex SendGrid();

    [GeneratedRegex("""\bsk-ant-[A-Za-z0-9_-]{20,}""", RegexOptions.None, Timeout)]
    private static partial Regex Anthropic();

    [GeneratedRegex("""\bsk-(?!ant-)(proj-|svcacct-)?[A-Za-z0-9_-]{40,}""", RegexOptions.None, Timeout)]
    private static partial Regex OpenAi();

    [GeneratedRegex("""\bnpm_[A-Za-z0-9]{36}\b""", RegexOptions.None, Timeout)]
    private static partial Regex Npm();
}
