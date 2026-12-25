using SecCheck.Rules.Secrets;

namespace SecCheck.Rules.Browser;

/// <summary>Decides from a name whether it holds a login token or a password.</summary>
public static class BrowserNames
{
    /// <summary>These are made to be read by scripts, or give no access to an account.</summary>
    private static readonly string[] HarmlessTokens = ["csrf", "xsrf", "push", "fcm", "device", "design", "theme"];

    public static bool IsToken(string name)
    {
        var single = name.TrimEnd('s', 'S');
        return (SecretNames.IsSecret(single) || single.EndsWith("jwt", StringComparison.OrdinalIgnoreCase)) && !IsHarmless(name);
    }

    public static bool IsLoginHeader(string name) =>
        name.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
        || (name.Contains('-') && name.EndsWith("token", StringComparison.OrdinalIgnoreCase) && !IsHarmless(name));

    public static bool IsHarmless(string name) =>
        HarmlessTokens.Any(word => name.Contains(word, StringComparison.OrdinalIgnoreCase));
}
