using System.Text;
using System.Text.RegularExpressions;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

/// <summary>Finds texts in TypeScript that are the value of a secret.</summary>
public static partial class TypeScriptSecrets
{
    private static readonly HashSet<string> HeaderMethods = ["set", "append"];

    public static IEnumerable<FoundSecret> Find(TypeScriptFile file)
    {
        foreach (var (i, line, text) in WholeTexts(file.Tokens))
        {
            var token = file.Tokens[i];
            if (TokenFormats.IsMatch(text))
                continue; // SEC002 reports known formats.

            if (SecretValues.PasswordIn(text) is { } password)
                yield return new FoundSecret(
                    "connection string", "A connection string or address contains a password", line, password);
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
    /// Each text with the token that ends it and the line where it starts. The pieces of
    /// <c>`Host=${host};Password=x`</c> are put together, with a mark for each value.
    /// </summary>
    private static IEnumerable<(int Index, int Line, string Text)> WholeTexts(IReadOnlyList<TypeScriptToken> tokens)
    {
        var open = new Stack<(int Line, StringBuilder Text)>(); // A value can have a template in it.
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            switch (token.Kind)
            {
                case TokenKind.Text:
                    yield return (i, token.Line, token.Value);
                    break;
                case TokenKind.TemplateStart:
                    open.Push((token.Line, new StringBuilder(token.Value)));
                    break;
                case TokenKind.TemplateMiddle or TokenKind.TemplateEnd:
                    open.Peek().Text.Append(SecretValues.Unknown).Append(token.Value);
                    if (token.Kind == TokenKind.TemplateEnd)
                    {
                        var (line, text) = open.Pop();
                        yield return (i, line, text.ToString());
                    }

                    break;
            }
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
                return KeyAt(index - 2);

            case "=":
                // name: string = 'text', and also name?: string and name!: string. A type can be a text too.
                if (At(index - 3).IsSymbol(":") && At(index - 2).Kind is TokenKind.Name or TokenKind.Text)
                    return KeyAt(At(index - 4).Kind == TokenKind.Symbol && At(index - 4).Value is "?" or "!" ? index - 5 : index - 4);
                return KeyAt(index - 2);

            case "??" or "||" or "??=" or "||=" or "==" or "===" or "!=" or "!==":
                return NameAt(index - 2);

            // headers.set('X-Api-Key', 'text')
            case "," when At(index - 3).IsSymbol("(") && HeaderMethods.Contains(At(index - 4).Value ?? ""):
                return At(index - 2).Kind is TokenKind.Name or TokenKind.Text ? At(index - 2).Value : null;

            default:
                return null;
        }

        TypeScriptToken At(int position) => position >= 0 ? tokens[position] : default;

        // name and config['password']. A text is only a name in the place of a key. Anywhere else it could be a secret itself.
        string? NameAt(int position) => At(position) switch
        {
            { Kind: TokenKind.Name } token => token.Value,
            { Kind: TokenKind.Symbol, Value: "]" } when At(position - 1).Kind == TokenKind.Text && At(position - 2).IsSymbol("[")
                && (At(position - 3).IsSymbol("?.") || TypeScriptReader.EndsValue(tokens, position - 3)) => At(position - 1).Value,
            _ => null
        };

        // Also 'api-key' and ['api-key'], where an object or a class gives a name to a value.
        string? KeyAt(int position) =>
            At(position).Kind == TokenKind.Text && StartsMember(position) ? At(position).Value
            : At(position).IsSymbol("]") && At(position - 1).Kind == TokenKind.Text && At(position - 2).IsSymbol("[")
                && StartsMember(position - 2) ? At(position - 1).Value
            : NameAt(position);

        bool StartsMember(int position) => At(position - 1) is { Kind: TokenKind.Symbol, Value: "{" or "}" or "," or ";" };
    }

    [GeneratedRegex(@"^(Bearer|Basic)\s+(?<value>\S+)$", RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture)]
    private static partial Regex AuthorizationHeader();
}
