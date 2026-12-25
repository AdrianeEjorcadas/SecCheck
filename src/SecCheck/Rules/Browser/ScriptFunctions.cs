using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

/// <param name="Name">The name of the class for a method called intercept, because that says more.</param>
/// <param name="Parameters">Between the ( and the ).</param>
public sealed record ScriptFunction(string Name, CodeRange Parameters, CodeRange Body, bool IsInterceptor);

public static class ScriptFunctions
{
    private static readonly HashSet<string> OtherWords = ["if", "for", "while", "switch", "catch", "with", "return", "constructor"];

    /// <summary>
    /// Finds <c>name(a) { }</c> and <c>name = (a) => value</c>. An interceptor is one that Angular calls: it has the type
    /// HttpInterceptorFn, is called intercept, or takes an HttpHandlerFn and is not called in this file.
    /// </summary>
    public static IReadOnlyList<ScriptFunction> Find(TypeScriptFile file)
    {
        var tokens = file.Tokens;
        var functions = new List<ScriptFunction>();
        var className = "";
        for (var i = 0; i < tokens.Count - 1; i++)
        {
            if (tokens[i].Kind != TokenKind.Name)
                continue;

            var name = tokens[i].Value;
            if (name == "class" && tokens[i + 1].Kind == TokenKind.Name)
                className = tokens[i + 1].Value;

            if (tokens[i + 1].IsSymbol("(") && !OtherWords.Contains(name) && BodyAfter(tokens, tokens.CloseOf(i + 1)) is { } body)
            {
                var parameters = new CodeRange(i + 2, tokens.CloseOf(i + 1));
                var isIntercept = name == "intercept" && parameters.Length > 0;
                functions.Add(new ScriptFunction(
                    isIntercept && className.Length > 0 ? className : name, parameters, body,
                    isIntercept || (Contains(tokens, parameters, "HttpHandlerFn") && !IsCalled(tokens, name, i))));
            }
            else if (ArrowAfter(tokens, i) is var (open, isInterceptor))
            {
                var close = tokens.CloseOf(open);
                functions.Add(new ScriptFunction(
                    name, new CodeRange(open + 1, close), tokens.ValueAt(close + 1),
                    isInterceptor || (Contains(tokens, new CodeRange(open, close), "HttpHandlerFn") && !IsCalled(tokens, name, i))));
            }
        }

        return functions;
    }

    /// <summary>The { } after <c>)</c> or <c>): Type</c>. Null for a call.</summary>
    private static CodeRange? BodyAfter(IReadOnlyList<TypeScriptToken> tokens, int close)
    {
        var start = close + 1;
        if (start < tokens.Count && tokens[start].IsSymbol(":"))
        {
            while (++start < tokens.Count && !tokens[start].IsSymbol("{") && tokens[start].Value is not (";" or "," or ")" or "}" or "="))
            {
            }
        }

        return start < tokens.Count && tokens[start].IsSymbol("{") ? new CodeRange(start, tokens.CloseOf(start) + 1) : null;
    }

    /// <summary>The ( of <c>name = (a) => </c> and <c>name: HttpInterceptorFn = async (a) => </c>.</summary>
    private static (int Open, bool IsInterceptor)? ArrowAfter(IReadOnlyList<TypeScriptToken> tokens, int name)
    {
        var isInterceptor = At(name + 1).IsSymbol(":") && At(name + 2).IsName("HttpInterceptorFn");
        var open = name + (isInterceptor ? 3 : 1);
        if (!At(open).IsSymbol("="))
            return null;
        if (At(++open).IsName("async"))
            open++;
        if (!At(open).IsSymbol("("))
            return null;

        var next = At(tokens.CloseOf(open) + 1);
        return next.IsSymbol("=>") || next.IsSymbol(":") ? (open, isInterceptor) : null;

        TypeScriptToken At(int index) => index < tokens.Count ? tokens[index] : default;
    }

    private static bool Contains(IReadOnlyList<TypeScriptToken> tokens, CodeRange range, string name) =>
        Enumerable.Range(range.Start, Math.Max(0, range.Length)).Any(i => tokens[i].IsName(name));

    private static bool IsCalled(IReadOnlyList<TypeScriptToken> tokens, string name, int declaration) =>
        Enumerable.Range(0, tokens.Count - 1).Any(i => i != declaration && tokens[i].IsName(name) && tokens[i + 1].IsSymbol("("));
}
