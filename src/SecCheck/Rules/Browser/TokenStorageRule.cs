using SecCheck.Rules.Secrets;
using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

public sealed class TokenStorageRule : IRule
{
    private static readonly HashSet<string> Storages = ["localStorage", "sessionStorage"];

    /// <summary>These are made to be read by scripts, or give no access to an account.</summary>
    private static readonly string[] HarmlessTokens = ["csrf", "xsrf", "push", "fcm", "device", "design", "theme"];

    public RuleInfo Info { get; } = new(
        "AUTH005",
        "Login token in browser storage",
        "Every script on the page can read this storage. One XSS mistake or one bad npm package is then enough to copy the "
            + "token and use the account from another computer.",
        "Let the API set the token in a cookie with HttpOnly, Secure and SameSite, which scripts cannot read. The API must then "
            + "also protect requests that change something against CSRF.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var values = new ScriptValues(context);
        foreach (var file in context.TypeScriptFiles.Where(file => !file.IsTestCode))
        {
            foreach (var (storage, line, key, value) in FindWrites(file, values))
            {
                if (NameOfToken(key, NamesIn(file, value, values)) is { } name)
                {
                    yield return new Finding(
                        Info, Severity.Medium, file.File, line, $"{storage} {name}",
                        $"{name} is kept in {storage}, where every script on the page can read it"
                            + (storage == "localStorage" ? ", also after the browser was closed" : ""));
                }
                else if (!key.IsFixed)
                    context.AddLimit($"{file.File.RelativePath}:{line}: cannot see what this puts in {storage}");
            }
        }
    }

    /// <summary>The name decides, because the token itself only exists when the app runs.</summary>
    private static string? NameOfToken(ScriptValue key, IEnumerable<string> valueNames)
    {
        var text = key.Text.Replace(ScriptValue.Gap.ToString(), "");
        if (IsToken(text))
            return text;

        return IsHarmless(text) ? null : key.OpenValues.Select(LastName).Concat(valueNames).FirstOrDefault(IsToken);
    }

    private static IEnumerable<string> NamesIn(TypeScriptFile file, CodeRange value, ScriptValues values)
    {
        // JSON.stringify({ accessToken: ... }) keeps everything that is in it.
        var tokens = file.Tokens.Skip(value.Start).Take(value.Length).ToList();
        return tokens.Any(token => token.IsName("stringify"))
            ? tokens.Where(token => token.Kind == TokenKind.Name).Select(token => token.Value)
            : values.Read(file, value).OpenValues.Select(LastName);
    }

    /// <summary>
    /// For example <c>accessToken</c> for <c>response.accessToken</c>, and <c>getToken</c> for <c>getToken()</c>. Empty for
    /// <c>decodeToken(...)</c>, because its result is something else.
    /// </summary>
    private static string LastName(OpenValue value) =>
        value.Name.EndsWith("(...)", StringComparison.Ordinal) ? "" : value.Name.Split('.')[^1].Replace("()", "");

    private static bool IsToken(string name)
    {
        var single = name.TrimEnd('s', 'S');
        return (SecretNames.IsSecret(single) || single.EndsWith("jwt", StringComparison.OrdinalIgnoreCase))
            && !IsHarmless(name);
    }

    private static bool IsHarmless(string name) =>
        HarmlessTokens.Any(word => name.Contains(word, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<(string Storage, int Line, ScriptValue Key, CodeRange Value)> FindWrites(
        TypeScriptFile file, ScriptValues values)
    {
        var tokens = file.Tokens;
        for (var i = 0; i < tokens.Count - 3; i++)
        {
            if (tokens[i].Kind != TokenKind.Name || StorageOf(file, tokens[i].Value, values) is not { } storage)
                continue;

            var line = tokens[i].Line;
            if (tokens[i + 1].IsSymbol("["))
            {
                // localStorage['token'] = value
                var close = tokens.CloseOf(i + 1);
                if (close + 1 < tokens.Count && tokens[close + 1].IsSymbol("="))
                    yield return (storage, line, values.Read(file, new CodeRange(i + 2, close)), tokens.ValueAt(close + 2));
            }
            else if (tokens[i + 1].Value is "." or "?." && tokens[i + 2].IsName("setItem") && tokens[i + 3].IsSymbol("("))
            {
                if (tokens.Arguments(i + 3) is [var key, var value])
                    yield return (storage, line, values.Read(file, key), value);
            }
            else if (tokens[i + 1].IsSymbol(".") && tokens[i + 3].IsSymbol("="))
            {
                // localStorage.token = value
                yield return (storage, line, new ScriptValue(tokens[i + 2].Value, []), tokens.ValueAt(i + 4));
            }
        }
    }

    /// <summary>Also for <c>private storage = window.localStorage</c>, which is then used as <c>this.storage</c>.</summary>
    private static string? StorageOf(TypeScriptFile file, string name, ScriptValues values)
    {
        if (Storages.Contains(name))
            return name;

        return values.NamesIn(file).Of(name)
            .Where(assignment => assignment.Value is { Length: 1 or 3 })
            .Select(assignment => file.Tokens[assignment.Value!.Value.End - 1].Value)
            .FirstOrDefault(Storages.Contains);
    }
}
