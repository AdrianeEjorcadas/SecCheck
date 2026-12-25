using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

/// <param name="Name">How the code writes it, without texts, because a text could be a secret.</param>
/// <param name="IsCleaned">True when it went through <c>sanitize</c>.</param>
public sealed record OpenValue(string Name, bool IsCleaned = false);

/// <param name="Text">The fixed parts, with <see cref="Gap"/> in place of each value that can change.</param>
public sealed record ScriptValue(string Text, IReadOnlyList<OpenValue> OpenValues)
{
    public const char Gap = '\0';

    public bool IsFixed => OpenValues.Count == 0;
}

/// <summary>Works out which parts of a value are fixed in the code, and which parts can change.</summary>
public sealed class ScriptValues(ScanContext context)
{
    private static readonly string[] Calculations = ["-", "*", "/", "%", "**", "==", "!=", "===", "!=="];

    /// <summary>The result is a number, or a text without characters that mean something in HTML or in an address.</summary>
    private static readonly HashSet<string> SafeCalls =
        ["Number", "parseInt", "parseFloat", "toFixed", "encodeURIComponent", "randomUUID"];

    private static readonly HashSet<string> CallsThatKeepTheText =
        ["trim", "toLowerCase", "toUpperCase", "toString", "asReadonly"];

    private static readonly ScriptValue Nothing = new("", []);

    private readonly Dictionary<TypeScriptFile, ScriptNames> _names = [];
    private readonly HashSet<(TypeScriptFile File, string Name)> _open = [];

    public ScriptNames NamesIn(TypeScriptFile file)
    {
        if (!_names.TryGetValue(file, out var names))
            _names[file] = names = new ScriptNames(file);
        return names;
    }

    public ScriptValue Read(TypeScriptFile file, CodeRange range)
    {
        var tokens = file.Tokens;
        range = Unwrap(tokens, range);
        if (range.Length <= 0)
            return Nothing;

        if (tokens.Find(range, "=>").Any())
            return Open("a function");

        // condition ? a : b
        if (tokens.Find(range, "?").Select(i => (int?)i).FirstOrDefault() is { } question)
        {
            var colon = ColonOf(tokens, new CodeRange(question + 1, range.End));
            return OneOf(
                [Read(file, new CodeRange(question + 1, colon)), Read(file, new CodeRange(Math.Min(colon + 1, range.End), range.End))]);
        }

        var choices = tokens.Split(range, "||", "??");
        if (choices.Count > 1)
            return OneOf([.. choices.Select(choice => Read(file, choice))]);
        if (tokens.Split(range, "&&") is { Count: > 1 } conditions)
            return Read(file, conditions[^1]);
        if (tokens.Find(range, Calculations).Any() || tokens[range.Start].IsSymbol("!"))
            return new ScriptValue("0", []);
        return tokens.Split(range, "+") is { Count: > 1 } parts
            ? Join(parts.Select(part => Read(file, part)))
            : ReadSingle(file, range);
    }

    /// <summary>Removes what does not change the value: <c>(a)</c>, <c>a!</c> and <c>a as Type</c>.</summary>
    private static CodeRange Unwrap(IReadOnlyList<TypeScriptToken> tokens, CodeRange range)
    {
        while (true)
        {
            var depth = 0;
            var end = range.End;
            for (var i = range.Start; i < range.End; i++)
            {
                if (depth == 0 && i > range.Start && tokens[i] is { Kind: TokenKind.Name, Value: "as" or "satisfies" }
                    && !tokens[i - 1].IsSymbol("."))
                {
                    end = i;
                    break;
                }

                depth += tokens[i].DepthChange();
            }

            var next = range with { End = end };
            if (next.Length > 1 && tokens[next.End - 1].IsSymbol("!"))
                next = next with { End = next.End - 1 };
            if (next.Length > 1 && tokens[next.Start].IsSymbol("(") && tokens.CloseOf(next.Start) == next.End - 1)
                next = new CodeRange(next.Start + 1, next.End - 1);
            if (next == range)
                return range;
            range = next;
        }
    }

    private static int ColonOf(IReadOnlyList<TypeScriptToken> tokens, CodeRange range)
    {
        var questions = 0;
        foreach (var i in tokens.Find(range, "?", ":"))
        {
            if (tokens[i].IsSymbol("?"))
                questions++;
            else if (questions-- == 0)
                return i;
        }

        return range.End;
    }

    private ScriptValue ReadSingle(TypeScriptFile file, CodeRange range)
    {
        var tokens = file.Tokens;
        var first = tokens[range.Start];
        var last = tokens[range.End - 1];

        if (range.Length == 1)
        {
            return first.Kind switch
            {
                TokenKind.Text => new ScriptValue(first.Value, []),
                TokenKind.Number or TokenKind.Regex => new ScriptValue(first.Value, []),
                TokenKind.Name when first.Value is "true" or "false" or "null" or "undefined" => Nothing,
                TokenKind.Name => ReadName(file, first.Value, isField: false),
                _ => Open(first.Value)
            };
        }

        if (first.Kind == TokenKind.TemplateStart && tokens.CloseOf(range.Start) == range.End - 1)
            return ReadTemplate(file, range);

        if (range.Length == 3 && first.IsName("this") && last.Kind == TokenKind.Name)
            return ReadName(file, last.Value, isField: true);
        if (tokens.Skip(range.Start).Take(range.Length).Select((t, i) => i % 2 == 0 ? t.Kind == TokenKind.Name : t.IsSymbol(".")).All(x => x)
            && last.Kind == TokenKind.Name)
            return ReadMember(file, range);

        if (last.IsSymbol(")") && tokens.OpenOf(range.End - 1) is var open && open > range.Start)
            return ReadCall(file, range, open);

        return Open(Describe(tokens, range));
    }

    private ScriptValue ReadTemplate(TypeScriptFile file, CodeRange range)
    {
        var parts = new List<ScriptValue>();
        var depth = 0;
        var start = range.Start;
        for (var i = range.Start; i < range.End; i++)
        {
            var token = file.Tokens[i];
            if (token.Kind == TokenKind.TemplateEnd)
                depth--;
            if (token.Kind is TokenKind.TemplateStart or TokenKind.TemplateMiddle or TokenKind.TemplateEnd
                && depth == (token.Kind == TokenKind.TemplateMiddle ? 1 : 0))
            {
                if (i > range.Start)
                    parts.Add(Read(file, new CodeRange(start, i)));
                parts.Add(new ScriptValue(token.Value, []));
                start = i + 1;
            }

            if (token.Kind == TokenKind.TemplateStart)
                depth++;
        }

        return Join(parts);
    }

    private ScriptValue ReadCall(TypeScriptFile file, CodeRange range, int open)
    {
        var tokens = file.Tokens;
        var method = tokens[open - 1].Value;
        var arguments = tokens.Arguments(open);
        if (SafeCalls.Contains(method))
            return new ScriptValue("0", []);
        if (CallsThatKeepTheText.Contains(method) && open - 2 > range.Start)
            return Read(file, new CodeRange(range.Start, open - 2));
        if (method == "String" && arguments is [var only])
            return Read(file, only);

        // SecurityContext.NONE cleans nothing.
        var isCleaned = method == "sanitize"
            && !arguments.Any(argument => tokens[argument.End - 1].IsName("NONE") || tokens[argument.End - 1].Value == "0");
        return new ScriptValue(ScriptValue.Gap.ToString(), [new OpenValue(Describe(tokens, range), isCleaned)]);
    }

    private ScriptValue ReadName(TypeScriptFile file, string name, bool isField)
    {
        if (!_open.Add((file, name)))
            return Nothing; // html = html + "x": the other values of html decide.

        try
        {
            return SourcesOf(file, name, isField) is { } sources
                ? OneOf([.. sources.Select(source => Read(source.File, source.Value))], name)
                : Open(name);
        }
        finally
        {
            _open.Remove((file, name));
        }
    }

    /// <summary>Reads <c>environment.apiUrl</c>, when environment is an object that is written in the code.</summary>
    private ScriptValue ReadMember(TypeScriptFile file, CodeRange range)
    {
        var path = file.Tokens.Skip(range.Start).Take(range.Length).Where(t => t.Kind == TokenKind.Name).Select(t => t.Value).ToList();
        var isField = path[0] == "this";
        var shown = string.Join('.', path.Skip(isField ? 1 : 0));
        var sources = SourcesOf(file, path[isField ? 1 : 0], isField);
        foreach (var property in path.Skip(isField ? 2 : 1))
        {
            var found = sources?.Select(source => PropertyOf(source.File, source.Value, property)).ToList();
            sources = found is null || found.Contains(null) ? null : [.. found.Select(source => source!.Value)];
        }

        return sources is null ? Open(shown) : OneOf([.. sources.Select(source => Read(source.File, source.Value))], shown);
    }

    private static (TypeScriptFile File, CodeRange Value)? PropertyOf(TypeScriptFile file, CodeRange value, string name)
    {
        var tokens = file.Tokens;
        value = Unwrap(tokens, value);
        if (value.Length < 2 || !tokens[value.Start].IsSymbol("{") || tokens.CloseOf(value.Start) != value.End - 1)
            return null;

        foreach (var part in tokens.Split(new CodeRange(value.Start + 1, value.End - 1), ","))
        {
            if (part.Length > 2 && tokens[part.Start].Value == name && tokens[part.Start + 1].IsSymbol(":"))
                return (file, new CodeRange(part.Start + 2, part.End));
        }

        return null;
    }

    /// <summary>Every value that a name gets in the code. Null when it can also get one from outside.</summary>
    private IReadOnlyList<(TypeScriptFile File, CodeRange Value)>? SourcesOf(TypeScriptFile file, string name, bool isField)
    {
        // A template or another file can change a field that is not private or readonly.
        var names = NamesIn(file);
        if (isField && !names.OwnFields.Contains(name))
            return null;

        if (!isField && names.Imports.TryGetValue(name, out var original))
        {
            var exported = context.TypeScriptFiles
                .Where(other => !other.IsTestCode && other != file && NamesIn(other).Exports.Contains(original))
                .Select(other => SourcesOf(other, original, isField: false))
                .ToList();
            return exported.Count == 0 || exported.Contains(null) ? null : [.. exported.SelectMany(sources => sources!)];
        }

        var values = names.Of(name);
        return values.Count == 0 || values.Any(value => value.Value is null)
            ? null
            : [.. values.Select(value => (file, value.Value!.Value))];
    }

    private static ScriptValue Open(string name) => new(ScriptValue.Gap.ToString(), [new OpenValue(name)]);

    private static ScriptValue Join(IEnumerable<ScriptValue> parts)
    {
        var all = parts.ToList();
        return new ScriptValue(string.Concat(all.Select(part => part.Text)), [.. all.SelectMany(part => part.OpenValues)]);
    }

    /// <summary>One of several values, when it is not known which. If they differ, their text is not known either.</summary>
    private static ScriptValue OneOf(IReadOnlyList<ScriptValue> values, string? shown = null)
    {
        var texts = values.Select(value => value.Text).Where(text => text.Length > 0).Distinct().ToList();
        var open = values.SelectMany(value => value.OpenValues).Distinct().ToList();
        if (shown is not null && open.Count > 0)
            open = [new OpenValue(shown, open.All(value => value.IsCleaned))];
        return new ScriptValue(
            texts.Count switch { 0 => "", 1 => texts[0], _ => open.Count == 0 ? texts[0] : ScriptValue.Gap.ToString() }, open);
    }

    /// <summary>For example <c>article.body</c> or <c>render(...)</c>.</summary>
    private static string Describe(IReadOnlyList<TypeScriptToken> tokens, CodeRange range)
    {
        var words = new List<string>();
        for (var i = range.Start; i < range.End; i++)
        {
            var token = tokens[i];
            if (token.DepthChange() > 0)
            {
                var close = tokens.CloseOf(i);
                words.Add((token.Value, close == i + 1) switch
                {
                    ("(", true) => "()",
                    ("(", _) => "(...)",
                    ("[", _) => "[...]",
                    _ => "{...}"
                });
                i = close;
            }
            else if (token.Kind == TokenKind.Name && words is [.., var before] && char.IsLetterOrDigit(before[^1]))
                words.Add(" " + token.Value);
            else if (token.Kind == TokenKind.Name || token.Value is "." or "?.")
                words.Add(token.Value);
        }

        var text = string.Concat(words);
        return text.StartsWith("this.", StringComparison.Ordinal) ? text[5..] : text;
    }
}
