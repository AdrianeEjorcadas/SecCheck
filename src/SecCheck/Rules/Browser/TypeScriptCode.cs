using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

/// <summary>A part of a file: the tokens from <paramref name="Start"/> up to, but not including, <paramref name="End"/>.</summary>
public readonly record struct CodeRange(int Start, int End)
{
    public int Length => End - Start;
}

/// <summary>Finds the few shapes that the rules need in a list of tokens, such as the arguments of a call.</summary>
public static class TypeScriptCode
{
    private static readonly HashSet<string> WordsThatContinue = ["as", "satisfies", "in", "instanceof"];

    /// <summary>What each token does to the depth: opens a group, closes one, or neither.</summary>
    public static int DepthChange(this TypeScriptToken token) => token switch
    {
        { Kind: TokenKind.TemplateStart } => 1,
        { Kind: TokenKind.TemplateEnd } => -1,
        { Kind: TokenKind.Symbol, Value: "(" or "[" or "{" } => 1,
        { Kind: TokenKind.Symbol, Value: ")" or "]" or "}" } => -1,
        _ => 0
    };

    /// <summary>The token that closes the group that opens at <paramref name="open"/>.</summary>
    public static int CloseOf(this IReadOnlyList<TypeScriptToken> tokens, int open)
    {
        var depth = 0;
        for (var i = open; i < tokens.Count; i++)
        {
            depth += tokens[i].DepthChange();
            if (depth == 0)
                return i;
        }

        return tokens.Count;
    }

    /// <summary>The token that opens the group that closes at <paramref name="close"/>.</summary>
    public static int OpenOf(this IReadOnlyList<TypeScriptToken> tokens, int close)
    {
        var depth = 0;
        for (var i = close; i >= 0; i--)
        {
            depth += tokens[i].DepthChange();
            if (depth == 0)
                return i;
        }

        return 0;
    }

    /// <summary>The positions of a symbol in a range, but not those inside a group.</summary>
    public static IEnumerable<int> Find(this IReadOnlyList<TypeScriptToken> tokens, CodeRange range, params string[] symbols)
    {
        var depth = 0;
        for (var i = range.Start; i < range.End; i++)
        {
            if (depth == 0 && tokens[i].Kind == TokenKind.Symbol && symbols.Contains(tokens[i].Value))
                yield return i;
            depth += tokens[i].DepthChange();
        }
    }

    public static IReadOnlyList<CodeRange> Split(
        this IReadOnlyList<TypeScriptToken> tokens, CodeRange range, params string[] symbols)
    {
        var parts = new List<CodeRange>();
        var start = range.Start;
        foreach (var position in tokens.Find(range, symbols))
        {
            parts.Add(new CodeRange(start, position));
            start = position + 1;
        }

        parts.Add(new CodeRange(start, range.End));
        return parts;
    }

    /// <summary>The arguments of the call whose ( is at <paramref name="open"/>.</summary>
    public static IReadOnlyList<CodeRange> Arguments(this IReadOnlyList<TypeScriptToken> tokens, int open) =>
        [.. tokens.Split(new CodeRange(open + 1, tokens.CloseOf(open)), ",").Where(argument => argument.Length > 0)];

    /// <summary>The value that starts here. It ends at a ; or , or at a line that does not continue it.</summary>
    public static CodeRange ValueAt(this IReadOnlyList<TypeScriptToken> tokens, int start)
    {
        var depth = 0;
        for (var i = start; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (depth == 0 && i > start && (token.IsSymbol(";") || token.IsSymbol(",") || StartsStatement(tokens, i)))
                return new CodeRange(start, i);

            depth += token.DepthChange();
            if (depth < 0)
                return new CodeRange(start, i);
        }

        return new CodeRange(start, tokens.Count);
    }

    private static bool StartsStatement(IReadOnlyList<TypeScriptToken> tokens, int index)
    {
        var token = tokens[index];
        var before = tokens[index - 1];
        var isFinished = before.Kind != TokenKind.Symbol || before.Value is ")" or "]" or "}" or "!" or "++" or "--" or ">";
        var continues = token.Kind == TokenKind.Name
            ? WordsThatContinue.Contains(token.Value)
            : token.Kind == TokenKind.Symbol && token.Value is not ("@" or "{" or "}" or "!" or "++" or "--");
        return token.StartsLine && isFinished && !continues && !before.IsName("await") && !before.IsName("new");
    }
}
