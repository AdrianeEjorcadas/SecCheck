using System.Text.RegularExpressions;

namespace SecCheck.Rules.Secrets;

/// <summary>Decides from a value whether it is a real secret, or something like a placeholder or a label.</summary>
public static partial class SecretValues
{
    /// <summary>Stands for a part of a text that is only known when the app runs, such as <c>{host}</c>.</summary>
    public const char Unknown = '\0';

    private const int LongEnoughForAKey = 24;

    private static readonly string[] PlaceholderWords =
        ["changeme", "changethis", "placeholder", "replaceme", "replacewith", "replacethis", "usersecrets", "notset"];

    public static bool IsPlaceholder(string value)
    {
        var text = value.Trim();
        if (text.Length == 0 || text.Distinct().Count() == 1) // Such as "****".
            return true;
        if ((text[0], text[^1]) is ('<', '>') or ('{', '}') or ('%', '%') or ('[', ']')
            || text.StartsWith("${", StringComparison.Ordinal)
            || text.StartsWith("#{", StringComparison.Ordinal)
            || text.StartsWith("$(", StringComparison.Ordinal))
            return true;

        var letters = string.Concat(text.Where(char.IsLetter)).ToLowerInvariant();
        return letters.StartsWith("your", StringComparison.Ordinal) || PlaceholderWords.Any(letters.Contains);
    }

    /// <summary>
    /// For string literals in code, where a name such as <c>ResetPassword</c> often holds a route or a label.
    /// A secret has a digit or an unusual symbol, or is as long as a key.
    /// </summary>
    public static bool LooksLikeSecret(string value) =>
        value.Length >= 8
        && !value.Any(char.IsWhiteSpace)
        && !IsPlaceholder(value)
        && !IsAddress(value)
        && (value.Any(c => char.IsDigit(c) || (!char.IsLetter(c) && !"-_.:/".Contains(c)))
            || value.Length >= LongEnoughForAKey);

    public static bool IsAddress(string value) =>
        value.StartsWith('/') || value.Contains("://", StringComparison.Ordinal);

    /// <summary>True for a connection string or URL that has a real password in it.</summary>
    public static bool ContainsPassword(string value) => PasswordIn(value) is not null;

    /// <summary>
    /// The first real password in a connection string or URL, or null. When an unknown part follows, the fixed start has to
    /// look like a secret itself: <c>key-{apiKey}</c> has none.
    /// </summary>
    public static string? PasswordIn(string value)
    {
        for (var match = PasswordInText().Match(value); match.Success; match = match.NextMatch())
        {
            var password = match.Groups["value"].Value;
            var end = password.IndexOf(Unknown);
            if (end < 0 && !IsPlaceholder(password))
                return password;
            if (end >= 0 && LooksLikeSecret(password[..end]))
                return password[..end];
        }

        return null;
    }

    // The forms are Host=x;Password=y, then scheme://user:y@host, where Redis needs no user, then host:6379,password=y.
    // The last one has to start like an address, because "name,password=required" is an ordinary text.
    [GeneratedRegex(
        """(^|;)\s*(password|pwd|accountkey|sharedaccesskey)\s*=\s*(?<value>[^;]+)"""
            + """|://[^\s/:@]*:(?<value>[^\s/@]+)@"""
            + """|^\s*[^\s,=/]+:[\d\0]+,(.*,)?\s*password\s*=\s*(?<value>[^,]+)""",
        RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture,
        matchTimeoutMilliseconds: 2000)]
    private static partial Regex PasswordInText();
}
