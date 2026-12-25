using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

public sealed class OpenCorsRule : IRule
{
    public RuleInfo Info { get; } = new(
        "AUTH003",
        "CORS open to every website",
        "Any page that a user visits can read responses from this API. If cookies are allowed too, it can do so as that "
            + "user.",
        "List the addresses of your own frontend with WithOrigins(...), read from configuration.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.CSharpFiles.Where(f => !f.IsTestCode))
        {
            foreach (var call in file.Root.DescendantNodes().OfType<InvocationExpressionSyntax>())
            {
                if (!AllowsEveryOrigin(call))
                    continue;

                var (severity, effect) = AllowsCredentials(call)
                    ? (Severity.High, "allows every website, together with AllowCredentials")
                    : (Severity.Medium, "allows every website");
                if (call.IsDevelopmentOnly())
                    (severity, effect) = (Severity.Low, $"{effect} (only in development)");

                // A chain is one node that starts at its first line, so take the line of the method name.
                var name = call.Expression is MemberAccessExpressionSyntax member ? member.Name : call.Expression;
                yield return new Finding(
                    Info, severity, file.File, CSharpFile.LineOf(name), call.MethodName()!,
                    $"{call.MethodName()} {effect}");
            }
        }
    }

    private static bool AllowsEveryOrigin(InvocationExpressionSyntax call) => call.MethodName() switch
    {
        "AllowAnyOrigin" => true,
        "SetIsOriginAllowed" => call.ArgumentList.Arguments is [{ Expression: LambdaExpressionSyntax lambda }]
            && AlwaysTrue(lambda),
        "WithOrigins" => call.ArgumentList.Arguments.Any(a =>
            a.Expression is LiteralExpressionSyntax { Token.Value: "*" }),
        _ => false
    };

    private static bool AlwaysTrue(LambdaExpressionSyntax lambda) =>
        (lambda.ExpressionBody ?? (lambda.Block?.Statements is [ReturnStatementSyntax only] ? only.Expression : null))
        .IsKind(SyntaxKind.TrueLiteralExpression);

    /// <summary>One policy is one lambda, whether it is a single chain or several statements.</summary>
    private static bool AllowsCredentials(InvocationExpressionSyntax call)
    {
        var policy = call.Ancestors().FirstOrDefault(n => n is LambdaExpressionSyntax)
            ?? call.Ancestors().FirstOrDefault(n => n is StatementSyntax);
        return policy?.DescendantNodes().OfType<InvocationExpressionSyntax>()
            .Any(other => other.MethodName() == "AllowCredentials") == true;
    }
}
