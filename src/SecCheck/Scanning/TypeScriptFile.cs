namespace SecCheck.Scanning;

public enum TokenKind
{
    Name,
    Number,

    /// <summary>'text', "text", or `text` without values in it.</summary>
    Text,

    /// <summary>In `a ${b} c ${d} e`, the parts are a start, a middle and an end. The tokens of b and d are between them.</summary>
    TemplateStart,
    TemplateMiddle,
    TemplateEnd,
    Regex,
    Symbol
}

/// <param name="Value">For a text, what is between the quotes. Escapes such as \n stay as they are written.</param>
/// <param name="StartsLine">True when it is the first token on its line.</param>
public readonly record struct TypeScriptToken(TokenKind Kind, string Value, int Line, bool StartsLine)
{
    public bool IsSymbol(string symbol) => Kind == TokenKind.Symbol && Value == symbol;

    public bool IsName(string name) => Kind == TokenKind.Name && Value == name;
}

/// <summary>A TypeScript file as a flat list of words, texts and symbols, without comments.</summary>
public sealed record TypeScriptFile(SourceFile File, IReadOnlyList<TypeScriptToken> Tokens)
{
    private static readonly string[] TestEndings = [".spec.ts", ".test.ts"];
    private static readonly string[] TestFolders = ["e2e", "cypress", "playwright"];

    /// <summary>Test code never reaches the browser of a user.</summary>
    public bool IsTestCode =>
        TestEndings.Any(File.HasExtension)
        || File.RelativePath.Split('/')[..^1].Any(folder => TestFolders.Contains(folder, StringComparer.OrdinalIgnoreCase));

    /// <summary>Files that end in .d.ts only describe types.</summary>
    public static bool IsTypeScript(SourceFile file) => file.HasExtension(".ts") && !file.HasExtension(".d.ts");
}
