using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Injection;

/// <summary>
/// Looks for SQL text and not for database calls, because the text is often built in one method and run by another.
/// </summary>
public sealed partial class SqlInjectionRule : IRule
{
    // These take an interpolated string apart, and send its values as parameters.
    private static readonly HashSet<string> SafeMethods =
    [
        "FromSql", "FromSqlInterpolated", "ExecuteSql", "ExecuteSqlAsync", "ExecuteSqlInterpolated",
        "ExecuteSqlInterpolatedAsync", "SqlQuery"
    ];

    public RuleInfo Info { get; } = new(
        "INJ001",
        "SQL built from text",
        "A value with a quote in it can change the command, for example to skip a password check or to read other tables.",
        "Write a parameter in the SQL, such as \"WHERE id = @id\", and give the value separately. In EF Core, use LINQ or "
            + "FromSql($\"...\"). A table or column name cannot be a parameter: choose it from a fixed list.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var reader = new BuiltTextReader(context);
        var summaries = new Dictionary<string, string?>(); // Each sql += "..." asks for the text of the same variable.
        foreach (var file in context.CSharpFiles)
        {
            // Outer expressions come first, so the smaller ones inside them have nothing new to report.
            var reported = new HashSet<ExpressionSyntax>();
            foreach (var node in file.Root.DescendantNodes())
            {
                if (ReadSql(node, reader, SummaryOf) is not var (expression, built, sql))
                    continue;

                var values = built.OpenValues.Where(reported.Add).ToList();
                if (values.Count == 0 || IsSafeUse(expression) || IsOnlyShown(expression))
                    continue;

                yield return new Finding(
                    Info, file.IsTestCode ? Severity.Low : Severity.High, file.File, CSharpFile.LineOf(expression),
                    $"{expression.PlaceName()} {sql}",
                    $"{expression.PlaceName()} puts {BuiltText.Describe(values)} into the text of an SQL command ({sql})");
            }
        }

        string? SummaryOf(string text)
        {
            if (!summaries.TryGetValue(text, out var summary))
                summaries[text] = summary = Summary(text);
            return summary;
        }
    }

    private static (ExpressionSyntax Expression, BuiltText Built, string Sql)? ReadSql(
        SyntaxNode node, BuiltTextReader reader, Func<string, string?> summaryOf)
    {
        switch (node)
        {
            // Only a part of the SQL is here, so the whole variable tells whether it is SQL.
            case VariableDeclaratorSyntax { Initializer.Value: { } start } variable when IsBuilt(start):
                return Judge(start, () => reader.ReadVariable(variable));
            case AssignmentExpressionSyntax { Left: IdentifierNameSyntax target } assignment
                when IsBuilt(assignment.Right) || assignment.IsKind(SyntaxKind.AddAssignmentExpression):
                return Judge(assignment.Right, () => reader.ReadVariable(target));
            case ExpressionSyntax expression when IsBuilt(expression) && !IsStartOfSum(expression):
                return Judge(expression, () => null);
            default:
                return null;
        }

        (ExpressionSyntax, BuiltText, string)? Judge(ExpressionSyntax expression, Func<BuiltText?> readAll)
        {
            var built = reader.Read(expression);
            if (built.OpenValues.Count == 0)
                return null;
            return (summaryOf(built.Text) ?? summaryOf(readAll()?.Text ?? "")) is { } sql ? (expression, built, sql) : null;
        }
    }

    private static bool IsBuilt(ExpressionSyntax expression) => expression switch
    {
        InterpolatedStringExpressionSyntax => true,
        BinaryExpressionSyntax both => both.IsKind(SyntaxKind.AddExpression),
        InvocationExpressionSyntax call => call.MethodName() is "Format" or "Concat",
        _ => false
    };

    /// <summary>a + b in a + b + c. The whole sum was read already, and has the same start and all the values.</summary>
    private static bool IsStartOfSum(ExpressionSyntax expression) =>
        expression.IsKind(SyntaxKind.AddExpression)
        && expression.Parent is BinaryExpressionSyntax both && both.IsKind(SyntaxKind.AddExpression) && both.Left == expression;

    private static bool IsSafeUse(ExpressionSyntax expression) => expression switch
    {
        not InterpolatedStringExpressionSyntax => false,
        { Parent: ArgumentSyntax { Parent.Parent: InvocationExpressionSyntax call } } =>
            SafeMethods.Contains(call.MethodName() ?? "") && !IsOldEntityFramework(call),
        { Parent: EqualsValueClauseSyntax { Parent.Parent: VariableDeclarationSyntax declaration } } =>
            declaration.Type.SimpleName() == "FormattableString",
        _ => false
    };

    /// <summary>Entity Framework 6 also has SqlQuery, but there it takes plain text.</summary>
    private static bool IsOldEntityFramework(SyntaxNode node) =>
        node.SyntaxTree.GetCompilationUnitRoot().Usings.Any(u => u.Name?.ToString() == "System.Data.Entity");

    /// <summary>A log line, a message on the screen or an exception does not run the SQL in it.</summary>
    private static bool IsOnlyShown(ExpressionSyntax expression) => expression.Parent?.Parent?.Parent switch
    {
        InvocationExpressionSyntax call => call.MethodName() is { } name
            && (name.StartsWith("Log", StringComparison.Ordinal) || name is "Write" or "WriteLine" or "Show"),
        ObjectCreationExpressionSyntax creation => creation.Type.SimpleName().EndsWith("Exception", StringComparison.Ordinal),
        _ => false
    };

    /// <summary>Such as "SELECT users", or null when the text is not SQL.</summary>
    private static string? Summary(string text)
    {
        if (Sql().Match(text) is not { Success: true } match)
            return null;
        var table = match.Groups["table"].Value;
        return $"{match.Groups["verb"].Value.ToUpperInvariant()} {table}".TrimEnd();
    }

    // "Select a file from the list" is not SQL, so a word with one capital needs the next keyword to have one too.
    [GeneratedRegex(
        """
        ^\s*(
            (?<verb>SELECT|select)\b.*?\b(?i:FROM)\b      | (?<verb>Select)\b.*?\bFrom\b
          | (?<verb>INSERT|insert)\s+(?i:INTO)\b          | (?<verb>Insert)\s+Into\b
          | (?<verb>DELETE|delete)\s+(?i:FROM)\b          | (?<verb>Delete)\s+From\b
          | (?<verb>UPDATE|update)\s+(?<table>[^\s?]+)\s+(?i:SET)\b.* | (?<verb>Update)\s+(?<table>[^\s?]+)\s+Set\b.*
          | (?<verb>UPDATE|update|Update)\s+\?\s+(?i:SET)\b.*
          | (?<verb>EXEC|EXECUTE|CALL|exec)\b(?=\s+[\w\[?])
        )(\s+(?<table>[\w.\[\]"`]+))?
        """,
        RegexOptions.ExplicitCapture | RegexOptions.IgnorePatternWhitespace | RegexOptions.Singleline)]
    private static partial Regex Sql();
}
