using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecCheck.Rules;

internal static class SyntaxHelpers
{
    /// <summary>The last part of a name: <c>Authorize</c> for <c>Microsoft.AspNetCore.Authorization.Authorize</c>.</summary>
    public static string SimpleName(this TypeSyntax type) => type switch
    {
        QualifiedNameSyntax qualified => qualified.Right.Identifier.ValueText,
        AliasQualifiedNameSyntax alias => alias.Name.Identifier.ValueText,
        SimpleNameSyntax simple => simple.Identifier.ValueText,
        _ => type.ToString()
    };

    public static string SimpleName(this AttributeSyntax attribute) => WithoutSuffix(attribute.Name.SimpleName(), "Attribute");

    public static string WithoutSuffix(string name, string suffix) =>
        name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.Ordinal) ? name[..^suffix.Length] : name;

    /// <summary><c>AllowAnyOrigin</c> for <c>policy.AllowAnyOrigin()</c>.</summary>
    public static string? MethodName(this InvocationExpressionSyntax call) => call.Expression switch
    {
        MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
        SimpleNameSyntax simple => simple.Identifier.ValueText,
        _ => null
    };

    /// <summary><c>FallbackPolicy</c> for both <c>options.FallbackPolicy</c> and <c>FallbackPolicy</c>.</summary>
    public static string? MemberName(this ExpressionSyntax expression) => expression switch
    {
        MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
        IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
        _ => null
    };

    /// <summary>The methods called before this one in the same chain, and this one.</summary>
    public static IEnumerable<string> CallChain(this InvocationExpressionSyntax call)
    {
        for (ExpressionSyntax? current = call; current is InvocationExpressionSyntax step;
             current = (step.Expression as MemberAccessExpressionSyntax)?.Expression)
        {
            if (step.MethodName() is { } name)
                yield return name;
        }
    }

    /// <summary>Where a node is: <c>UserRepository.Find</c>, or <c>Program</c> for a file without a class.</summary>
    public static string PlaceName(this SyntaxNode node)
    {
        var member = node.Ancestors().OfType<MemberDeclarationSyntax>().FirstOrDefault() switch
        {
            MethodDeclarationSyntax method => method.Identifier.ValueText,
            PropertyDeclarationSyntax property => property.Identifier.ValueText,
            ConstructorDeclarationSyntax => "constructor",
            FieldDeclarationSyntax field => field.Declaration.Variables[0].Identifier.ValueText,
            _ => null
        };
        var type = node.Ancestors().OfType<BaseTypeDeclarationSyntax>().FirstOrDefault()?.Identifier.ValueText ?? "Program";
        return member is null ? type : $"{type}.{member}";
    }

    /// <summary>True inside <c>if (app.Environment.IsDevelopment()) { ... }</c>, but not inside its else.</summary>
    public static bool IsDevelopmentOnly(this SyntaxNode node) =>
        node.Ancestors().OfType<IfStatementSyntax>().Any(branch =>
            branch.Statement.Span.Contains(node.Span)
            && branch.Condition.DescendantNodesAndSelf(IsTrueOnlyWithItsParts).OfType<InvocationExpressionSyntax>()
                .Any(call => call.MethodName() == "IsDevelopment"));

    /// <summary>
    /// True for (a) and a &amp;&amp; b. Not for a || b, !a or a == false: those can hold in production too, and a finding
    /// there must not get a lower severity.
    /// </summary>
    private static bool IsTrueOnlyWithItsParts(SyntaxNode condition) =>
        condition.IsKind(SyntaxKind.ParenthesizedExpression) || condition.IsKind(SyntaxKind.LogicalAndExpression);
}
