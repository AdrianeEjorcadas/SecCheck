using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

public sealed class JwtValidationRule : IRule
{
    // All of these are on by default, so only an explicit "false" is a problem. ValidateIssuerSigningKey is not here:
    // it is off by default, and the signature itself is checked either way.
    private static readonly Dictionary<string, string> Checks = new()
    {
        ["RequireSignedTokens"] = "accepts tokens without a signature, which anyone can write",
        ["ValidateLifetime"] = "accepts expired tokens, so a stolen one works forever",
        ["RequireExpirationTime"] = "accepts tokens that never expire",
        ["ValidateIssuer"] = "accepts tokens from another issuer, if it uses the same key",
        ["ValidateAudience"] = "accepts tokens that were made for another app"
    };

    public RuleInfo Info { get; } = new(
        "AUTH002",
        "JWT validation switched off",
        "The token is the only proof of who the caller is. Each check that is off makes a wrong token acceptable.",
        "Remove the line, because the default is safe, and set ValidIssuer and ValidAudience to your own values.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.CSharpFiles.Where(f => !f.IsTestCode))
        {
            foreach (var assignment in file.Root.DescendantNodes().OfType<AssignmentExpressionSyntax>())
            {
                if (assignment.Left.MemberName() is not { } name || Judge(name, assignment) is not var (severity, problem))
                    continue;

                if (assignment.IsDevelopmentOnly())
                    (severity, problem) = (Severity.Low, $"{problem} (only in development)");
                yield return new Finding(Info, severity, file.File, CSharpFile.LineOf(assignment), name, problem);
            }
        }
    }

    private static (Severity, string)? Judge(string name, AssignmentExpressionSyntax assignment)
    {
        if (name == "SignatureValidator" && OnlyReadsTheToken(assignment.Right))
            return (Severity.High, "SignatureValidator only reads the token, so nothing checks its signature");
        if (!assignment.Right.IsKind(SyntaxKind.FalseLiteralExpression))
            return null;
        if (name == "RequireHttpsMetadata")
            return (Severity.Medium, "RequireHttpsMetadata = false allows the signing keys to be loaded without HTTPS");
        if (!Checks.TryGetValue(name, out var effect))
            return null;

        // Reading an expired token is a normal step when a refresh token is exchanged for a new one.
        return name == "ValidateLifetime" && IsForExpiredTokens(assignment)
            ? (Severity.Low, "ValidateLifetime = false is normal for a refresh. Check that nothing else uses this method")
            : (Severity.High, $"{name} = false {effect}");
    }

    private static bool OnlyReadsTheToken(ExpressionSyntax validator) =>
        validator is LambdaExpressionSyntax
        && validator.DescendantTokens().Any(t =>
            t.ValueText is "JwtSecurityToken" or "JsonWebToken" or "ReadJwtToken" or "ReadJsonWebToken" or "ReadToken")
        && !validator.DescendantTokens().Any(t => t.ValueText.StartsWith("Validate", StringComparison.Ordinal));

    private static bool IsForExpiredTokens(SyntaxNode node) =>
        node.Ancestors().OfType<MethodDeclarationSyntax>()
            .Any(method => method.Identifier.ValueText.Contains("Expired", StringComparison.Ordinal));
}
