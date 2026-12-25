using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class TypeScriptReaderTests
{
    [Theory]
    [InlineData("a.b?.c ?? d", "a . b ?. c ?? d")]
    [InlineData("x = y; // z = 'a'", "x = y ;")]
    [InlineData("a /* b ' ` */ c", "a c")]
    [InlineData("const s = 'it\\'s // no comment';", "const s = 'it\\'s // no comment' ;")]
    [InlineData("m: Map<string, Array<string>> = n", "m : Map < string , Array < string > > = n")]
    [InlineData("@Input() #name = 1_000.5e3;", "@ Input ( ) #name = 1_000.5e3 ;")]
    [InlineData("a ? .5 : b?.5:c", "a ? . 5 : b ? . 5 : c")]
    [InlineData("#!/usr/bin/env node\na", "a")]
    public void Code_is_split_without_comments(string code, string expected) => Assert.Equal(expected, Show(code));

    [Theory]
    [InlineData("`plain`", "'plain'")]
    [InlineData("`a ${b} c ${d} e`", "`a ${ b } c ${ d } e`")]
    [InlineData("`${ {a: 1}.a }`", "`${ { a : 1 } . a }`")]
    [InlineData("`a ${ `b ${c}` } d`", "`a ${ `b ${ c }` } d`")]
    [InlineData("`\\` \\${a} $ {`", "'\\` \\${a} $ {'")]
    public void Values_in_a_template_are_code(string code, string expected) => Assert.Equal(expected, Show(code));

    [Theory]
    [InlineData("x = /['\"`]/g.test(y)", "x = /['\"`]/g . test ( y )")]
    [InlineData("return /[/]'/;", "return /[/]'/ ;")]
    [InlineData("a.replace(/\\/'/, b)", "a . replace ( /\\/'/ , b )")]
    [InlineData("a / b / c", "a / b / c")]
    [InlineData("(a) / b[0] / 2 / c", "( a ) / b [ 0 ] / 2 / c")]
    [InlineData("i++ / 2; a! / b / c", "i ++ / 2 ; a ! / b / c")]
    [InlineData("!/'/.test(a)", "! /'/ . test ( a )")]
    [InlineData("range.in / 2 / 3", "range . in / 2 / 3")]
    public void Regular_expression_is_not_a_division(string code, string expected) => Assert.Equal(expected, Show(code));

    [Fact]
    public void Lines_are_counted_through_comments_and_templates()
    {
        var tokens = TypeScriptReader.Read("a /*\n\n*/ b\r\n`x\n${c}\n` d\ne");

        Assert.Equal(
            [("a", 1, true), ("b", 3, true), ("x\n", 4, true), ("c", 5, false), ("\n", 5, false), ("d", 6, false), ("e", 7, true)],
            tokens.Select(t => (t.Value, t.Line, t.StartsLine)));
    }

    [Theory]
    [InlineData("a\nb = 'open\n';", 2)]
    [InlineData("`open", 1)]
    [InlineData("`open ${a", 1)]
    [InlineData("\n/* open", 2)]
    [InlineData("'open\\", 1)]
    [InlineData("/*", 1)]
    public void Text_without_an_end_is_an_error(string code, int line) =>
        Assert.Contains($"line {line} ", Assert.Throws<FormatException>(() => TypeScriptReader.Read(code)).Message);

    [Fact]
    public void Unreadable_file_makes_the_scan_incomplete()
    {
        using var folder = new TestFolder().With("web/a.ts", "const a = 'open").With("web/types.d.ts", "'").With("web/b.ts", "b");

        var context = new ScanContext(folder.Root);

        Assert.Equal("web/b.ts", Assert.Single(context.TypeScriptFiles).File.RelativePath);
        var gap = Assert.Single(context.Gaps);
        Assert.True(gap.IsFailure);
        Assert.Contains("web/a.ts as TypeScript", gap.Message);
    }

    [Theory]
    [InlineData("src/a.spec.ts", true)]
    [InlineData("e2e/a.ts", true)]
    [InlineData("src/a.ts", false)]
    [InlineData("src/e2e.ts", false)]
    public void Test_code_is_known_by_its_path(string path, bool expected) =>
        Assert.Equal(expected, new TypeScriptFile(new SourceFile(path, path), []).IsTestCode);

    private static string Show(string code) => string.Join(' ', TypeScriptReader.Read(code).Select(t => t.Kind switch
    {
        TokenKind.Text => $"'{t.Value}'",
        TokenKind.TemplateStart => $"`{t.Value}${{",
        TokenKind.TemplateMiddle => $"}}{t.Value}${{",
        TokenKind.TemplateEnd => $"}}{t.Value}`",
        _ => t.Value
    }));
}
