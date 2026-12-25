using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecCheck.Scanning;

/// <param name="Project">Null for a file outside every project folder.</param>
public sealed record CSharpFile(SourceFile File, DotNetProject? Project, CompilationUnitSyntax Root)
{
    private static readonly CSharpParseOptions Options = new(LanguageVersion.Preview);

    public bool IsTestCode => Project?.IsTest == true;

    public static CSharpFile Parse(SourceFile file, DotNetProject? project, string text) =>
        new(file, project, (CompilationUnitSyntax)CSharpSyntaxTree.ParseText(text, Options).GetRoot());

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
