using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

/// <summary>Which addresses reach a place in the code.</summary>
public enum Reach
{
    /// <summary>Only addresses that the code names.</summary>
    Named,
    Unclear,

    /// <summary>All addresses, except some that the code names.</summary>
    AllButNamed,
    All
}

/// <summary>
/// Reads the conditions about the address of a request in one interceptor. <c>if (isApi(req.url)) add()</c> and
/// <c>if (!isApi(req.url)) return next(req)</c> both name what gets the token. Without or with an extra !, they name what
/// does not get it.
/// </summary>
public sealed class AddressChecks(TypeScriptFile file, ScriptFunction interceptor, ScriptNames names)
{
    private static readonly HashSet<string> AnyOtherSite = ["http", "https", "http:", "https:", "http://", "https://", "//"];

    private readonly IReadOnlyList<TypeScriptToken> _tokens = file.Tokens;
    private readonly string _request = file.Tokens[interceptor.Parameters.Start].Value;

    public Reach ReachOf(int place)
    {
        var results = Conditions(place).ToList();
        return results.Contains(Reach.Named) ? Reach.Named : results.Count > 0 ? results.Min() : Reach.All;
    }

    private IEnumerable<Reach> Conditions(int place)
    {
        for (var i = interceptor.Body.Start; i < interceptor.Body.End - 1; i++)
        {
            if (_tokens[i].IsName("if") && _tokens[i + 1].IsSymbol("("))
            {
                var close = _tokens.CloseOf(i + 1);
                if (Names(new CodeRange(i + 2, close)) is not { } isNamed)
                    continue;

                var then = StatementAt(close + 1);
                var otherwise = then.End < _tokens.Count && _tokens[then.End].IsName("else") ? StatementAt(then.End + 1) : default;
                if (Has(then, place))
                    yield return ReachWhen(isNamed);
                else if (Has(otherwise, place))
                    yield return ReachWhen(!isNamed);
                else if (then.End <= place && Contains(then, "return"))
                    yield return ReachWhen(!isNamed);
                else if (then.Start > place && Contains(then, "clone"))
                    yield return Reach.Unclear; // The header was made before, and is only used here.
            }
            else if (_tokens[i].IsSymbol("?") && i < place && ChoiceAt(i, place) is { } isFirst
                && Names(new CodeRange(StartOfCondition(i), i)) is { } isNamed)
                yield return ReachWhen(isNamed == isFirst);
        }

        // req.clone({ url: base + req.url, ... }) sends everything to one site.
        for (var open = place; open > interceptor.Body.Start; open--)
        {
            if (_tokens[open].IsSymbol("{") && _tokens.CloseOf(open) > place
                && _tokens.Split(new CodeRange(open + 1, _tokens.CloseOf(open)), ",").Any(SetsOwnAddress))
                yield return Reach.Named;
        }
    }

    private static Reach ReachWhen(bool isNamed) => isNamed ? Reach.Named : Reach.AllButNamed;

    private bool SetsOwnAddress(CodeRange property) =>
        property.Length > 2 && _tokens[property.Start].IsName("url") && _tokens[property.Start + 1].IsSymbol(":")
        && !_tokens[property.Start + 2].IsName(_request);

    /// <summary>
    /// True when the condition holds for addresses that it names, false when it holds for all others. Null when it does not
    /// look at the address.
    /// </summary>
    private bool? Names(CodeRange condition, int depth = 0)
    {
        var isTurned = new Stack<bool>([false]);
        var isNot = false;
        for (var i = condition.Start; i < condition.End; i++)
        {
            var token = _tokens[i];
            if (token.IsSymbol("!"))
                isNot = !isNot;
            else if (token.Kind == TokenKind.Symbol && token.Value is "&&" or "||" or "," or "=>")
                isNot = false;
            else if (token.DepthChange() > 0)
            {
                isTurned.Push(isTurned.Peek() ^ isNot);
                isNot = false;
            }
            else if (token.DepthChange() < 0 && isTurned.Count > 1)
                isTurned.Pop();
            else if (token.Kind == TokenKind.Name && (i == 0 || !_tokens[i - 1].IsSymbol(".") || _tokens[i - 2].IsName("this")))
            {
                var isOpposite = isTurned.Peek() ^ isNot;
                if (IsAddress(i))
                    return !(isOpposite ^ ComparesOpposite(condition, i));

                // const isApi = req.url.startsWith(...)
                if (depth < 3 && names.Of(token.Value) is [{ Value: { } value }] && value.Start > interceptor.Body.Start
                    && value.End <= interceptor.Body.End && Names(value, depth + 1) is { } isNamed)
                    return isNamed ^ isOpposite;
            }
        }

        return null;
    }

    /// <summary>True for <c>req.url</c>, and for a call that gets the whole request, such as <c>isApi(req)</c>.</summary>
    private bool IsAddress(int index) =>
        _tokens[index].IsName(_request)
        && ((_tokens[index + 1].IsSymbol(".") && _tokens[index + 2].Value is "url" or "urlWithParams")
            || (_tokens[index - 1].IsSymbol("(") && _tokens[index + 1].IsSymbol(")") && !_tokens[index - 2].IsName("next")));

    /// <summary>True for <c>req.url !== x</c> and <c>req.url.startsWith('http')</c>, which both mean all other sites.</summary>
    private bool ComparesOpposite(CodeRange condition, int index)
    {
        var part = _tokens.ValueAt(index);
        var end = _tokens.Find(new CodeRange(index, Math.Min(part.End, condition.End)), "&&", "||").FirstOrDefault(Math.Min(part.End, condition.End));
        var tokens = _tokens.Skip(index).Take(end - index).ToList();
        var isNot = tokens.Any(token => token.IsSymbol("!==") || token.IsSymbol("!=") || token.IsName("false"));
        return isNot ^ tokens.Any(token => token.Kind == TokenKind.Text && AnyOtherSite.Contains(token.Value));
    }

    private CodeRange StatementAt(int start)
    {
        if (start < _tokens.Count && _tokens[start].IsSymbol("{"))
            return new CodeRange(start, _tokens.CloseOf(start) + 1);

        var end = _tokens.ValueAt(start).End;
        return new CodeRange(start, end < _tokens.Count && _tokens[end].IsSymbol(";") ? end + 1 : end);
    }

    /// <summary>For <c>condition ? a : b</c>: whether the place is in a, or null when it is in neither.</summary>
    private bool? ChoiceAt(int question, int place)
    {
        var all = _tokens.ValueAt(question + 1);
        if (!Has(all, place))
            return null;
        var colon = _tokens.Find(all, ":").FirstOrDefault(all.End);
        return place < colon;
    }

    private int StartOfCondition(int end)
    {
        var depth = 0;
        for (var i = end - 1; i > interceptor.Body.Start; i--)
        {
            depth -= _tokens[i].DepthChange();
            if (depth < 0 || (depth == 0 && (_tokens[i].IsName("return") || _tokens[i].Value is "=" or ";" or "," or "=>" or ":")))
                return i + 1;
        }

        return interceptor.Body.Start;
    }

    private static bool Has(CodeRange range, int place) => range.Start <= place && place < range.End;

    private bool Contains(CodeRange range, string name) => _tokens.Skip(range.Start).Take(range.Length).Any(token => token.IsName(name));
}
