using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

public sealed class TokenInterceptorRule : IRule
{
    private static readonly HashSet<string> HeaderMethods = ["set", "append"];

    public RuleInfo Info { get; } = new(
        "AUTH006",
        "Login token sent to every site",
        "An interceptor sees every request of the app. The first call to another site, such as a map or a file store, then "
            + "gives that site a token that works on your API.",
        "Add the token only when the address starts with the address of your API, and pass every other request on unchanged. "
            + "A list of addresses to skip is not enough, because it misses the next one.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.TypeScriptFiles.Where(file => !file.IsTestCode))
        {
            var functions = ScriptFunctions.Find(file);
            if (!functions.Any(function => function.IsInterceptor))
                continue;

            var places = PlacesThatAddToken(file.Tokens, functions);
            var names = new ScriptNames(file);
            foreach (var interceptor in functions.Where(function => function.IsInterceptor && function.Parameters.Length > 0))
            {
                var checks = new AddressChecks(file, interceptor, names);
                var worst = places
                    .Where(place => interceptor.Body.Start <= place && place < interceptor.Body.End)
                    .Select(place => (Place: place, Reach: checks.ReachOf(place)))
                    .OrderByDescending(x => x.Reach).ThenBy(x => x.Place)
                    .FirstOrDefault();
                var line = file.Tokens[worst.Place].Line;
                if (worst.Reach == Reach.Unclear)
                    context.AddLimit($"{file.File.RelativePath}:{line}: cannot see which sites get the login token");
                else if (worst.Reach != Reach.Named)
                {
                    yield return new Finding(
                        Info, Severity.Low, file.File, line, interceptor.Name,
                        worst.Reach == Reach.All
                            ? $"{interceptor.Name} adds the login token to every request, also to other sites"
                            : $"{interceptor.Name} adds the login token to every request that is not on a list, also to other sites");
                }
            }
        }
    }

    /// <summary>Where a token is added, and where a function is called that adds one.</summary>
    private static HashSet<int> PlacesThatAddToken(IReadOnlyList<TypeScriptToken> tokens, IReadOnlyList<ScriptFunction> functions)
    {
        var places = Enumerable.Range(0, tokens.Count).Where(i => IsTokenHeader(tokens, i)).ToHashSet();
        var helpers = functions.Where(function => !function.IsInterceptor).ToList();
        for (var before = -1; before != places.Count;)
        {
            before = places.Count;
            var adding = helpers
                .Where(helper => places.Any(place => helper.Body.Start <= place && place < helper.Body.End))
                .Select(helper => helper.Name)
                .ToHashSet();
            places.UnionWith(Enumerable.Range(0, tokens.Count - 1)
                .Where(i => tokens[i].Kind == TokenKind.Name && adding.Contains(tokens[i].Value) && tokens[i + 1].IsSymbol("(")));
        }

        return places;
    }

    /// <summary>True for <c>{ Authorization: token }</c> and <c>headers.set('Authorization', token)</c>.</summary>
    private static bool IsTokenHeader(IReadOnlyList<TypeScriptToken> tokens, int index)
    {
        if (tokens[index].Kind is not (TokenKind.Name or TokenKind.Text) || index + 1 == tokens.Count
            || !BrowserNames.IsLoginHeader(tokens[index].Value))
            return false;

        return tokens[index + 1].IsSymbol(":")
            || (tokens[index + 1].IsSymbol(",") && index > 1 && tokens[index - 1].IsSymbol("(") && HeaderMethods.Contains(tokens[index - 2].Value));
    }
}
