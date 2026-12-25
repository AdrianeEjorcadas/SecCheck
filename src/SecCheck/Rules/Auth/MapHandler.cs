using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecCheck.Rules.Auth;

internal enum MapHandlerKind
{
    /// <summary>It answers a request, so <c>app.Map</c> adds an endpoint.</summary>
    Endpoint,

    /// <summary>It sets up middleware for an address, as in <c>app.Map("/files", branch => branch.UseStaticFiles())</c>.</summary>
    Pipeline,

    /// <summary>One or the other, but the code here does not show which.</summary>
    Unclear,

    /// <summary>Not a function at all.</summary>
    None
}

/// <summary>Tells the two kinds of functions apart that <c>app.Map(route, function)</c> takes.</summary>
internal static class MapHandler
{
    private static readonly HashSet<string> OnHttpContext =
    [
        "Request", "Response", "User", "RequestServices", "RequestAborted", "Connection", "Session", "Items", "Features",
        "WebSockets", "TraceIdentifier"
    ];

    private static readonly HashSet<string> OnApplicationBuilder =
        ["ApplicationServices", "ServerFeatures", "Properties", "New", "Build"];

    /// <param name="methods">The parameters of each method that the handler can mean, when it is a name.</param>
    public static MapHandlerKind KindOf(ExpressionSyntax handler, IReadOnlyCollection<ParameterListSyntax> methods)
    {
        switch (handler)
        {
            case SimpleLambdaExpressionSyntax lambda:
                return KindByUse(lambda, lambda.Parameter);
            case ParenthesizedLambdaExpressionSyntax { ParameterList.Parameters: [{ Type: null } parameter] } lambda:
                return KindByUse(lambda, parameter);
            case ParenthesizedLambdaExpressionSyntax lambda:
                return TakesBuilder(lambda.ParameterList) ? MapHandlerKind.Pipeline : MapHandlerKind.Endpoint;
            case LiteralExpressionSyntax or InterpolatedStringExpressionSyntax or BaseObjectCreationExpressionSyntax:
                return MapHandlerKind.None;
        }

        // Methods with the same name can be of both kinds.
        return methods.Select(TakesBuilder).Distinct().ToList() switch
        {
            [true] => MapHandlerKind.Pipeline,
            [false] => MapHandlerKind.Endpoint,
            _ => MapHandlerKind.Unclear
        };
    }

    private static bool TakesBuilder(ParameterListSyntax list) =>
        list.Parameters is [{ Type: { } type }] && type.SimpleName() == "IApplicationBuilder";

    /// <summary>For <c>x => ...</c>, where only the use of x shows whether it is a request or a pipeline.</summary>
    private static MapHandlerKind KindByUse(LambdaExpressionSyntax lambda, ParameterSyntax parameter)
    {
        var used = lambda.Body.DescendantNodesAndSelf().OfType<MemberAccessExpressionSyntax>()
            .Where(member => member.Expression is IdentifierNameSyntax { Identifier: var name }
                && name.ValueText == parameter.Identifier.ValueText)
            .Select(member => member.Name.Identifier.ValueText).ToList();

        // A function that sets up a pipeline gives nothing back.
        var isEndpoint = used.Any(OnHttpContext.Contains) || lambda.Modifiers.Any(SyntaxKind.AsyncKeyword) || GivesBack(lambda.Body);
        var isPipeline = used.Any(name => OnApplicationBuilder.Contains(name) || AddsMiddleware(name));
        return (isEndpoint, isPipeline) switch
        {
            (true, false) => MapHandlerKind.Endpoint,
            (false, true) => MapHandlerKind.Pipeline,
            _ => MapHandlerKind.Unclear
        };
    }

    private static bool GivesBack(CSharpSyntaxNode body) =>
        body is BlockSyntax block
        && block.DescendantNodes(node => node is not (AnonymousFunctionExpressionSyntax or LocalFunctionStatementSyntax))
            .OfType<ReturnStatementSyntax>().Any(statement => statement.Expression is not null);

    /// <summary>True for Use, UseRouting, Run and MapWhen, but not for UserName.</summary>
    private static bool AddsMiddleware(string name) =>
        (name.StartsWith("Use", StringComparison.Ordinal) || name.StartsWith("Run", StringComparison.Ordinal)
            || name.StartsWith("Map", StringComparison.Ordinal))
        && (name.Length == 3 || char.IsUpper(name[3]));
}
