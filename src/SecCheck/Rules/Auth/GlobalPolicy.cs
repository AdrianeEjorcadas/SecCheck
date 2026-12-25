using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

/// <summary>Ordered, so that the strongest answer in an app is its maximum.</summary>
internal enum GlobalPolicyState
{
    None,

    /// <summary>There is a policy, but the scan cannot tell whether it requires a login.</summary>
    Unclear,
    RequiresLogin
}

/// <summary>Finds a setting that protects every endpoint without an attribute.</summary>
internal static class GlobalPolicy
{
    private static readonly string[] LoginRequirements =
        ["RequireAuthenticatedUser", "RequireRole", "RequireClaim", "RequireUserName", "DefaultPolicy"];

    private static readonly string[] ControllerMappings =
        ["MapControllers", "MapControllerRoute", "MapDefaultControllerRoute"];

    /// <param name="forControllers">
    /// Some settings only protect controllers. Minimal endpoints next to them stay open.
    /// </param>
    public static GlobalPolicyState Find(IEnumerable<CSharpFile> files, bool forControllers) => files
        .SelectMany(file => file.Root.DescendantNodes())
        .Select(node => StateOf(node, forControllers))
        .DefaultIfEmpty(GlobalPolicyState.None)
        .Max();

    private static GlobalPolicyState StateOf(SyntaxNode node, bool forControllers) => node switch
    {
        // options.FallbackPolicy = policy
        AssignmentExpressionSyntax assignment when assignment.Left.MemberName() == "FallbackPolicy" =>
            Judge(assignment.Right),

        InvocationExpressionSyntax call => call.MethodName() switch
        {
            "SetFallbackPolicy" when call.ArgumentList.Arguments is [var policy] => Judge(policy.Expression),
            _ when !forControllers => GlobalPolicyState.None,
            "RequireAuthorization" when call.CallChain().Intersect(ControllerMappings).Any() =>
                GlobalPolicyState.RequiresLogin,
            // app.MapGroup("/api").RequireAuthorization().MapControllers()
            var name when ControllerMappings.Contains(name) && call.CallChain().Contains("RequireAuthorization") =>
                GlobalPolicyState.RequiresLogin,
            "Add" when AddsAuthorizeFilter(call) => GlobalPolicyState.RequiresLogin,
            _ => GlobalPolicyState.None
        },
        _ => GlobalPolicyState.None
    };

    private static GlobalPolicyState Judge(ExpressionSyntax policy)
    {
        if (policy.IsKind(SyntaxKind.NullLiteralExpression)) // The default: no policy.
            return GlobalPolicyState.None;

        if (policy is IdentifierNameSyntax { Identifier.ValueText: var name }
            && policy.SyntaxTree.GetRoot().DescendantNodes().OfType<VariableDeclaratorSyntax>()
                .FirstOrDefault(v => v.Identifier.ValueText == name)?.Initializer?.Value is { } value
            && value is not IdentifierNameSyntax)
            return Judge(value);

        return policy.DescendantTokens().Any(token => LoginRequirements.Contains(token.ValueText))
            ? GlobalPolicyState.RequiresLogin
            : GlobalPolicyState.Unclear;
    }

    /// <summary><c>Filters.Add(new AuthorizeFilter())</c> or <c>Filters.Add&lt;AuthorizeFilter&gt;()</c></summary>
    private static bool AddsAuthorizeFilter(InvocationExpressionSyntax call) =>
        call.Expression is MemberAccessExpressionSyntax add
        && add.Expression.MemberName() == "Filters"
        && call.DescendantTokens().Any(token => token.ValueText == "AuthorizeFilter");
}
