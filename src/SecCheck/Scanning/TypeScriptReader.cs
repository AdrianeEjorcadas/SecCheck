namespace SecCheck.Scanning;

/// <summary>
/// Splits TypeScript into tokens. It knows no grammar, so it does not say what is a class or a call. That is enough to
/// tell code from comments and texts, which a text search cannot.
/// </summary>
public sealed class TypeScriptReader
{
    // Longest first. A double > is left as two, because it usually closes two lists of types.
    private static readonly string[] LongSymbols =
    [
        "...", "===", "!==", "**=", "<<=", "&&=", "||=", "??=",
        "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<"
    ];

    /// <summary>After these words comes a value, so a / starts a regular expression.</summary>
    private static readonly HashSet<string> WordsBeforeValue =
    [
        "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "instanceof", "else", "do", "yield", "await"
    ];

    private readonly string _text;
    private readonly List<TypeScriptToken> _tokens = [];

    /// <summary>One number for each open template: how many { are open inside its current value.</summary>
    private readonly Stack<int> _templates = [];

    private int _position;
    private int _line = 1;
    private bool _startsLine = true;

    private TypeScriptReader(string text) => _text = text;

    /// <exception cref="FormatException">A text, template or comment has no end.</exception>
    public static IReadOnlyList<TypeScriptToken> Read(string text)
    {
        var reader = new TypeScriptReader(text);
        reader.ReadAll();
        return reader._tokens;
    }

    private char Current => Peek(0);

    private char Peek(int offset) => _position + offset < _text.Length ? _text[_position + offset] : '\0';

    private bool IsAt(string value) => string.CompareOrdinal(_text, _position, value, 0, value.Length) == 0;

    private void ReadAll()
    {
        if (IsAt("#!"))
            SkipLine();

        while (_position < _text.Length)
        {
            if (char.IsWhiteSpace(Current) || Current == '\uFEFF')
                Skip(1);
            else if (IsAt("//"))
                SkipLine();
            else if (IsAt("/*"))
                Skip(IndexOf("*/", _position + 2) + 2 - _position);
            else if (Current is '\'' or '"')
                ReadText(Current);
            else if (Current == '`')
                ReadTemplate(TokenKind.TemplateStart);
            else if (Current == '}' && _templates.TryPeek(out var open) && open == 0)
                ReadTemplate(TokenKind.TemplateMiddle);
            else if (char.IsAsciiDigit(Current))
                Add(TokenKind.Number, LengthWhile(0, c => IsNamePart(c) || c == '.'));
            else if (IsNamePart(Current) || (Current == '#' && IsNamePart(Peek(1))))
                Add(TokenKind.Name, 1 + LengthWhile(1, IsNamePart));
            else if (Current == '/' && !EndsValue(_tokens, _tokens.Count - 1) && RegexLength() is var length and > 0)
                Add(TokenKind.Regex, length);
            else
                ReadSymbol();
        }

        if (_templates.Count > 0)
            throw NoEnd();
    }

    private static bool IsNamePart(char c) => char.IsLetterOrDigit(c) || c is '_' or '$' or '\\' || char.IsSurrogate(c);

    private int LengthWhile(int offset, Func<char, bool> belongs)
    {
        var length = 0;
        while (_position + offset + length < _text.Length && belongs(Peek(offset + length)))
            length++;
        return length;
    }

    private void ReadText(char quote)
    {
        var length = 1;
        while (Peek(length) != quote)
        {
            if (_position + length >= _text.Length || Peek(length) == '\n')
                throw NoEnd();
            length += Peek(length) != '\\' ? 1 : Peek(length + 1) == '\r' && Peek(length + 2) == '\n' ? 3 : 2;
        }

        Add(TokenKind.Text, length + 1, _text.Substring(_position + 1, length - 1));
    }

    /// <summary>Reads until the next value or the end. Starts at ` or at the } that closes a value.</summary>
    private void ReadTemplate(TokenKind kind)
    {
        var length = 1;
        while (Peek(length) != '`' && !(Peek(length) == '$' && Peek(length + 1) == '{'))
        {
            if (_position + length >= _text.Length)
                throw NoEnd();
            length += Peek(length) == '\\' ? 2 : 1;
        }

        var value = _text.Substring(_position + 1, length - 1);
        var hasValue = Peek(length) == '$';
        if (kind == TokenKind.TemplateStart && hasValue)
            _templates.Push(0);
        else if (kind == TokenKind.TemplateStart)
            kind = TokenKind.Text;
        else if (!hasValue)
        {
            _templates.Pop();
            kind = TokenKind.TemplateEnd;
        }

        Add(kind, length + (hasValue ? 2 : 1), value);
    }

    private void ReadSymbol()
    {
        if (_templates.Count > 0 && Current is '{' or '}')
            _templates.Push(_templates.Pop() + (Current == '{' ? 1 : -1));

        // In a?.5:1 the ? stands alone.
        var symbol = LongSymbols.FirstOrDefault(IsAt);
        Add(TokenKind.Symbol, symbol is null || (symbol == "?." && char.IsAsciiDigit(Peek(2))) ? 1 : symbol.Length);
    }

    /// <summary>0 when the line ends first. It is a division then, because a regular expression stays on one line.</summary>
    private int RegexLength()
    {
        var isInSet = false;
        for (var length = 1; Peek(length) is not ('\0' or '\n' or '\r'); length++)
        {
            switch (Peek(length))
            {
                case '\\':
                    length++;
                    break;
                case '[':
                    isInSet = true;
                    break;
                case ']':
                    isInSet = false;
                    break;
                case '/' when !isInSet:
                    return length + 1 + LengthWhile(length + 1, char.IsAsciiLetter);
            }
        }

        return 0;
    }

    /// <summary>True when a value ends at this token, so that a / after it is a division, and a [ after it reads a key.</summary>
    public static bool EndsValue(IReadOnlyList<TypeScriptToken> tokens, int index)
    {
        if (index < 0)
            return false;

        var token = tokens[index];
        return token.Kind switch
        {
            TokenKind.Name => !WordsBeforeValue.Contains(token.Value) || (index > 0 && tokens[index - 1].Value is "." or "?."),
            TokenKind.Symbol => token.Value is ")" or "]" or "++" or "--" || (token.Value == "!" && EndsValue(tokens, index - 1)),
            TokenKind.TemplateStart or TokenKind.TemplateMiddle => false,
            _ => true
        };
    }

    private void Add(TokenKind kind, int length, string? value = null)
    {
        _tokens.Add(new TypeScriptToken(kind, value ?? _text.Substring(_position, length), _line, _startsLine));
        Skip(length);
        _startsLine = false;
    }

    private void SkipLine()
    {
        var end = _text.IndexOf('\n', _position);
        Skip((end < 0 ? _text.Length : end) - _position);
    }

    private void Skip(int length)
    {
        var lines = _text.AsSpan(_position, length).Count('\n');
        _line += lines;
        _startsLine |= lines > 0;
        _position += length;
    }

    private int IndexOf(string value, int start)
    {
        var index = start > _text.Length ? -1 : _text.IndexOf(value, start, StringComparison.Ordinal);
        return index < 0 ? throw NoEnd() : index;
    }

    private FormatException NoEnd() => new($"What starts on line {_line} has no end");
}
