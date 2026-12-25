using System.Text.RegularExpressions;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

/// <summary>Finds texts in TypeScript that are the value of a secret.</summary>
public static partial class TypeScriptSecrets
{
    private static readonly HashSet<string> HeaderMethods = ["set", "append"];

    public static IEnumerable<FoundSecret> Find(TypeScriptFile file)
    {
        for (var i = 0; i < file.Tokens.Count; i++)
        {
            var token = file.Tokens[i];
            if (token.Kind is not (TokenKind.Text or TokenKind.TemplateStart) || TokenFormats.IsMatch(token.Value))
                continue; // SEC002 reports known formats.

            if (SecretValues.PasswordIn(token.Value) is { } password)
                yield return new FoundSecret(
                    "connection string", "A connection string or address contains a password", token.Line, password);
            else if (token.Kind != TokenKind.Text)
                continue;
            else if (AuthorizationHeader().Match(token.Value) is { Success: true } header
                && SecretValues.LooksLikeSecret(header.Groups["value"].Value))
                yield return new FoundSecret(
                    "Authorization header", "An Authorization header has a fixed value", token.Line, header.Groups["value"].Value);
            else if (SecretValues.LooksLikeSecret(token.Value) && TargetOf(file.Tokens, i) is { } name
                && SecretNames.IsSecret(name) && !IsMadeToBeSeen(name, token.Value))
                yield return new FoundSecret(name, $"\"{name}\" has a fixed value", token.Line, token.Value);
        }
    }

    /// <summary>
    /// True for a public key, which starts with pk, and for TOKEN_KEY = "app.token.v2", which only names a place to store one.
    /// </summary>
    private static bool IsMadeToBeSeen(string name, string value) =>
        value.StartsWith("pk_", StringComparison.Ordinal) || value.StartsWith("pk.", StringComparison.Ordinal)
        || (name.EndsWith("token", StringComparison.OrdinalIgnoreCase) && value.Contains("token", StringComparison.OrdinalIgnoreCase));

    /// <summary>The name that gets the text at <paramref name="index"/>, or is compared with it.</summary>
    private static string? TargetOf(IReadOnlyList<TypeScriptToken> tokens, int index)
    {
        var before = At(index - 1);
        if (before.Kind != TokenKind.Symbol)
            return null;

        switch (before.Value)
        {
            // In a ? b : 'text' the text does not belong to b.
            case ":" when !At(index - 3).IsSymbol("?"):
                return NameAt(index - 2);

            case "=":
                // name: string = 'text', and also name?: string and name!: string
                if (At(index - 3).IsSymbol(":") && At(index - 2).Kind == TokenKind.Name)
                    return NameAt(At(index - 4).Kind == TokenKind.Symbol && At(index - 4).Value is "?" or "!" ? index - 5 : index - 4);
                return NameAt(index - 2);

            case "??" or "||" or "??=" or "||=" or "==" or "===" or "!=" or "!==":
                return NameAt(index - 2);

            // headers.set('X-Api-Key', 'text')
            case "," when At(index - 3).IsSymbol("(") && HeaderMethods.Contains(At(index - 4).Value ?? ""):
                return NameAt(index - 2);

            default:
                return null;
        }

        TypeScriptToken At(int position) => position >= 0 ? tokens[position] : default;

        // The last case is config['password'].
        string? NameAt(int position) => At(position) switch
        {
            { Kind: TokenKind.Name or TokenKind.Text } token => token.Value,
            { Kind: TokenKind.Symbol, Value: "]" } when At(position - 1).Kind == TokenKind.Text => At(position - 1).Value,
            _ => null
        };
    }

    [GeneratedRegex(@"^(Bearer|Basic)\s+(?<value>\S+)$", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture)]
    private static partial Regex AuthorizationHeader();
}
