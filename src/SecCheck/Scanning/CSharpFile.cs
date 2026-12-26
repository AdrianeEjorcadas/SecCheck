using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecCheck.Scanning;

/// <param name="Project">Null for a file outside every project folder.</param>
public sealed record CSharpFile(SourceFile File, DotNetProject? Project, CompilationUnitSyntax Root)
{
    /// <summary>Far more than anyone writes. With many more, the parser takes minutes or runs out of stack.</summary>
    private const int MaxOpenBrackets = 500;

    /// <summary>"An expression is too long or complex to compile". The parser then returns an empty file.</summary>
    private const string TooComplex = "CS8078";

    private static readonly CSharpParseOptions Options = new(LanguageVersion.Preview);

    public bool IsTestCode => Project?.IsTest == true;

    /// <exception cref="FormatException">The code is nested too deeply to read it.</exception>
    public static CSharpFile Parse(SourceFile file, DotNetProject? project, string text)
    {
        if (!HasTooManyOpenBrackets(text))
        {
            var tree = CSharpSyntaxTree.ParseText(text, Options);
            if (tree.GetDiagnostics().All(problem => problem.Id != TooComplex))
                return new CSharpFile(file, project, (CompilationUnitSyntax)tree.GetRoot());
        }

        throw new FormatException("The code is nested too deeply");
    }

    /// <summary>Asked before parsing, because .NET ends the whole program when the stack is full.</summary>
    private static bool HasTooManyOpenBrackets(string text)
    {
        if (text.Count(c => c is '(' or '[' or '{') <= MaxOpenBrackets)
            return false;

        // Splitting $"{$"{ into tokens needs the stack too, so this one is only an estimate.
        if (text.Count(c => c == '$') > MaxOpenBrackets && DeepestIn(text) > MaxOpenBrackets)
            return true;

        // Only tokens tell a bracket in the code from one in a text or a comment.
        var open = 0;
        foreach (var token in SyntaxFactory.ParseTokens(text, options: Options))
        {
            switch (token.Kind())
            {
                case SyntaxKind.OpenParenToken or SyntaxKind.OpenBracketToken or SyntaxKind.OpenBraceToken:
                    open++;
                    break;
                case SyntaxKind.CloseParenToken or SyntaxKind.CloseBracketToken or SyntaxKind.CloseBraceToken:
                    open = Math.Max(0, open - 1);
                    break;
            }

            // An interpolated string is one token, with the code of its values in it.
            var inside = token.IsKind(SyntaxKind.InterpolatedStringToken) ? DeepestIn(token.Text) : 0;
            if (open + inside > MaxOpenBrackets)
                return true;
        }

        return false;
    }

    private static int DeepestIn(string text)
    {
        var (open, deepest) = (0, 0);
        foreach (var c in text)
        {
            open = c switch { '(' or '[' or '{' => open + 1, ')' or ']' or '}' => Math.Max(0, open - 1), _ => open };
            deepest = Math.Max(deepest, open);
        }

        return deepest;
    }

    /// <summary>
    /// The first line that an #if, #elif or #else leaves out, or null. No symbols are set here, not even DEBUG, and the
    /// parser keeps such code as plain text that no rule sees.
    /// </summary>
    public int? FirstLineLeftOut()
    {
        foreach (var part in Root.DescendantTrivia(node => node.ContainsDirectives))
        {
            if (part.IsKind(SyntaxKind.DisabledTextTrivia) && !string.IsNullOrWhiteSpace(part.ToString()))
                return part.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
        }

        return null;
    }

    public static int LineOf(SyntaxNodeOrToken node) => node.GetLocation()!.GetLineSpan().StartLinePosition.Line + 1;
}
