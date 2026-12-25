using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

/// <param name="Value">What the name gets, or null when it comes from outside, such as a parameter.</param>
public sealed record Assignment(CodeRange? Value);

/// <summary>
/// Everything that one file gives to each name. It does not know which part of the file a name belongs to. If one part
/// gives it a fixed text and another part gets it from outside, both count.
/// </summary>
public sealed class ScriptNames
{
    private static readonly HashSet<string> Modifiers =
        ["private", "protected", "public", "static", "readonly", "override", "declare", "accessor"];

    private static readonly HashSet<string> WordsBeforeGroup = ["if", "while", "switch", "with", "for"];

    private readonly IReadOnlyList<TypeScriptToken> _tokens;
    private readonly Dictionary<string, List<Assignment>> _assignments = [];

    public ScriptNames(TypeScriptFile file)
    {
        _tokens = file.Tokens;
        for (var i = 0; i < _tokens.Count; i++)
        {
            if (_tokens[i].Kind == TokenKind.Name)
                ReadName(i);
            else if (_tokens[i].IsSymbol("(") && IsParameterList(i))
                AddOutside(new CodeRange(i + 1, _tokens.CloseOf(i)));
        }
    }

    /// <summary>The fields that no other file and no template can change.</summary>
    public HashSet<string> OwnFields { get; } = [];

    /// <summary>Names from <c>import { a as b }</c>: b, and the a that the other file calls it.</summary>
    public Dictionary<string, string> Imports { get; } = [];

    /// <summary>Names from <c>export const a</c>.</summary>
    public HashSet<string> Exports { get; } = [];

    public IReadOnlyList<Assignment> Of(string name) => _assignments.GetValueOrDefault(name) ?? [];

    private void ReadName(int index)
    {
        var name = _tokens[index].Value;
        var before = index > 0 ? _tokens[index - 1] : default;
        var after = At(index + 1);

        if (name == "import" && !after.IsSymbol("(") && !before.IsSymbol("."))
            ReadImport(index);
        else if (name is "const" or "let" or "var" && (after.IsSymbol("{") || after.IsSymbol("[")))
            AddOutside(new CodeRange(index + 2, _tokens.CloseOf(index + 1)));
        else if (after.IsSymbol("=>"))
            Add(name, null);
        else if (after.Value is "=" or "+=" or "??=" or "||=" or "&&=" && after.Kind == TokenKind.Symbol)
            Add(name, _tokens.ValueAt(index + 2));

        var isDeclared = before.Kind == TokenKind.Name && before.Value is "const" or "let" or "var";
        var isField = name.StartsWith('#') && !before.IsSymbol(".") || IsModifier(index - 1);
        if (before.IsName("const") && At(index - 2).IsName("export"))
            Exports.Add(name);
        if (isDeclared && after.Kind == TokenKind.Name && after.Value is "of" or "in")
            Add(name, null);
        else if ((isDeclared || isField) && AfterType(index + 1) is { } equals)
            Add(name, _tokens.ValueAt(equals + 1));

        if (isField && (name.StartsWith('#') || HasModifier(index, "private") || HasModifier(index, "readonly")))
            OwnFields.Add(name);
    }

    /// <summary>In <c>name: Type = value</c>, the position of the =. Null without a type or a value.</summary>
    private int? AfterType(int index)
    {
        if (At(index).IsSymbol("!") || At(index).IsSymbol("?"))
            index++;
        if (!At(index).IsSymbol(":"))
            return null;

        var end = _tokens.Find(new CodeRange(index, _tokens.Count), "=", ";", ")", "}").FirstOrDefault(_tokens.Count);
        return At(end).IsSymbol("=") ? end : null;
    }

    private bool IsModifier(int index) => At(index) is { Kind: TokenKind.Name } word && Modifiers.Contains(word.Value);

    private bool HasModifier(int index, string modifier)
    {
        while (IsModifier(--index))
        {
            if (_tokens[index].IsName(modifier))
                return true;
        }

        return false;
    }

    private void ReadImport(int index)
    {
        while (++index < _tokens.Count && _tokens[index].Kind != TokenKind.Text)
        {
            if (_tokens[index].Kind != TokenKind.Name || _tokens[index].Value is "type" or "from" or "as")
                continue;
            if (At(index + 1).IsName("as"))
                Imports[At(index + 2).Value] = _tokens[index].Value;
            else if (!_tokens[index - 1].IsName("as"))
                Imports[_tokens[index].Value] = _tokens[index].Value;
        }
    }

    /// <summary>True for the ( of <c>(a) =></c>, <c>name(a) {</c> and <c>name(a): Type {</c>, but not of <c>if (a) {</c>.</summary>
    private bool IsParameterList(int open)
    {
        var after = At(_tokens.CloseOf(open) + 1);
        return after.IsSymbol("=>") || after.IsSymbol(":")
            || (after.IsSymbol("{") && open > 0 && !WordsBeforeGroup.Contains(_tokens[open - 1].Value));
    }

    private void AddOutside(CodeRange range)
    {
        for (var i = range.Start; i < range.End; i++)
        {
            if (_tokens[i].Kind == TokenKind.Name)
                Add(_tokens[i].Value, null);
        }
    }

    private void Add(string name, CodeRange? value)
    {
        if (!_assignments.TryGetValue(name, out var list))
            _assignments[name] = list = [];
        list.Add(new Assignment(value));
    }

    private TypeScriptToken At(int index) => index >= 0 && index < _tokens.Count ? _tokens[index] : default;
}
