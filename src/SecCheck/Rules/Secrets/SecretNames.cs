namespace SecCheck.Rules.Secrets;

/// <summary>Decides from a name whether its value should be secret.</summary>
public static class SecretNames
{
    private static readonly string[] Endings =
    [
        "password", "passwd", "pwd", "passphrase", "secret", "secretkey", "apikey", "accesskey", "privatekey",
        "signingkey", "encryptionkey", "securitykey", "jwtkey", "accountkey", "token"
    ];

    private static readonly string[] KeyOwners = ["jwt", "token", "auth", "encryption", "signing", "security"];

    /// <summary>For a variable or property, such as <c>dbPassword</c> or <c>JWT_KEY</c>.</summary>
    public static bool IsSecret(string name)
    {
        var letters = Letters(name);
        return Endings.Any(ending => letters.EndsWith(ending, StringComparison.Ordinal));
    }

    /// <summary>For a setting, such as <c>Jwt:Key</c>. "Key" alone says little, so its section decides.</summary>
    public static bool IsSecretSetting(string path)
    {
        var parts = path.Split(["__", ":"], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return false;

        return IsSecret(parts[^1])
            || (parts.Length > 1
                && Letters(parts[^1]) == "key"
                && KeyOwners.Any(owner => Letters(parts[^2]).Contains(owner, StringComparison.Ordinal)));
    }

    private static string Letters(string name) => string.Concat(name.Where(char.IsLetter)).ToLowerInvariant();
}
