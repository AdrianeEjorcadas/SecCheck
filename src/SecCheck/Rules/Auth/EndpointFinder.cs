using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

/// <summary>Finds every endpoint and works out who can call it, the way ASP.NET Core does.</summary>
internal sealed partial class EndpointFinder
{
    private static readonly string[] FrameworkBases = ["ControllerBase", "Controller"];
    private static readonly string[] AuthorizationInterfaces =
        ["IAuthorizationFilter", "IAsyncAuthorizationFilter", "IAuthorizeData"];
    private static readonly string[] AuthorizationHints = ["Auth", "Permission", "ApiKey", "RequiredScope", "RequireRole"];

    private readonly ScanContext _context;
    private readonly ProjectMap _projects;
    private readonly ClassIndex _classes;
    private readonly Dictionary<ClassInfo, GlobalPolicyState> _policies = [];

    private EndpointFinder(ScanContext context)
    {
        _context = context;
        _projects = new ProjectMap(context.Projects);
        _classes = new ClassIndex(context, _projects);
    }

    public static IEnumerable<Endpoint> Find(ScanContext context)
    {
        var finder = new EndpointFinder(context);
        return finder._classes.All.SelectMany(finder.EndpointsOf)
            .Concat(MinimalEndpointFinder.Find(context, finder._projects));
    }

    private IEnumerable<Endpoint> EndpointsOf(ClassInfo controller)
    {
        // ASP.NET Core only looks at public classes that can be created.
        if (!controller.Has(SyntaxKind.PublicKeyword) || controller.Has(SyntaxKind.AbstractKeyword)
            || controller.Has(SyntaxKind.StaticKeyword))
            yield break;

        var chain = _classes.ChainOf(controller);
        var classAttributes = chain.Classes.SelectMany(c => c.Attributes).ToList();
        if (!IsController(controller, chain, classAttributes))
            yield break;

        var methods =
            from type in chain.Classes
            from part in type.Parts
            from method in part.Syntax.Members.OfType<MethodDeclarationSyntax>()
            select (part.File, method);

        foreach (var (file, method) in methods)
        {
            var attributes = method.AttributeLists.SelectMany(list => list.Attributes).ToList();
            if (!IsAction(method, attributes, chain, classAttributes))
                continue;

            var route = attributes.FirstOrDefault(IsVerb) ?? attributes.FirstOrDefault(a => a.SimpleName() == "Route");
            yield return new Endpoint(
                file,
                CSharpFile.LineOf(route is null ? method.Identifier : route),
                VerbOf(route),
                attributes.Select(TemplateOf).FirstOrDefault(t => t.Length > 0) ?? "",
                controller.Name,
                method.Identifier.ValueText,
                AccessOf(controller, chain, classAttributes, attributes),
                HasCommentedAuthorize(method, method.Identifier)
                    || chain.Classes.SelectMany(c => c.Parts)
                        .Any(p => HasCommentedAuthorize(p.Syntax, p.Syntax.Identifier)));
        }
    }

    private static bool IsController(ClassInfo type, ClassChain chain, List<AttributeSyntax> attributes) =>
        !attributes.Any(a => a.SimpleName() == "NonController")
        && (type.Name.EndsWith("Controller", StringComparison.Ordinal)
            || FrameworkBases.Contains(chain.ExternalBase)
            || attributes.Any(a => a.SimpleName() is "ApiController" or "Controller"));

    private static bool IsAction(
        MethodDeclarationSyntax method, List<AttributeSyntax> attributes, ClassChain chain,
        List<AttributeSyntax> classAttributes)
    {
        if (!method.Modifiers.Any(SyntaxKind.PublicKeyword)
            || method.Modifiers.Any(SyntaxKind.StaticKeyword)
            || method.Modifiers.Any(SyntaxKind.AbstractKeyword)
            || attributes.Any(a => a.SimpleName() == "NonAction"))
            return false;

        // Without a verb, a public method is still an endpoint if its controller has a route. Easy to overlook.
        return attributes.Any(a => IsVerb(a) || a.SimpleName() == "Route")
            || (!method.Modifiers.Any(SyntaxKind.OverrideKeyword)
                && (chain.ExternalBase == "Controller" || classAttributes.Any(a => a.SimpleName() == "Route")));
    }

    private Access AccessOf(
        ClassInfo controller, ClassChain chain, List<AttributeSyntax> onClass, List<AttributeSyntax> onMethod)
    {
        var method = onMethod.Select(a => Judge(a, controller)).ToList();
        var type = onClass.Select(a => Judge(a, controller)).ToList();

        if (method.Contains(Access.Public))
            return Access.Public;
        if (type.Contains(Access.Public)) // [AllowAnonymous] beats every [Authorize], wherever it is.
            return method.Concat(type).Contains(Access.RequiresLogin) ? Access.AuthorizeIgnored : Access.Public;
        if (method.Contains(Access.RequiresLogin) || type.Contains(Access.RequiresLogin))
            return Access.RequiresLogin;

        switch (PolicyFor(controller))
        {
            case GlobalPolicyState.RequiresLogin:
                return Access.RequiresLogin;
            case GlobalPolicyState.Unclear:
                _context.AddLimit(
                    $"{controller.Name}: a fallback policy exists, but it is unclear whether it requires a login");
                return Access.Unknown;
        }

        if (method.Contains(Access.Unknown) || type.Contains(Access.Unknown))
        {
            _context.AddLimit($"{controller.Name}: uses an authorization attribute whose code is not in this folder");
            return Access.Unknown;
        }

        if (chain.ExternalBase is { } external && !FrameworkBases.Contains(external))
        {
            _context.AddLimit(
                $"{controller.Name}: its base class {external} could not be found, and could contain [Authorize]");
            return Access.Unknown;
        }

        return Access.Undecided;
    }

    /// <summary>What one attribute says. Undecided when it has nothing to do with access.</summary>
    private Access Judge(AttributeSyntax attribute, ClassInfo controller)
    {
        var name = attribute.SimpleName();
        if (name == "AllowAnonymous")
            return Access.Public;
        if (name == "Authorize")
            return Access.RequiresLogin;

        if ((_classes.Resolve(name + "Attribute", controller) ?? _classes.Resolve(name, controller)) is { } custom)
        {
            var bases = _classes.ChainOf(custom).Classes.SelectMany(c => c.BaseNames).ToList();
            return bases.Contains("AuthorizeAttribute") || bases.Intersect(AuthorizationInterfaces).Any()
                ? Access.RequiresLogin
                : Access.Undecided;
        }

        var text = name is "TypeFilter" or "ServiceFilter" ? attribute.ToString() : name;
        return AuthorizationHints.Any(hint => text.Contains(hint, StringComparison.Ordinal))
            ? Access.Unknown
            : Access.Undecided;
    }

    /// <summary>A controller in a shared project is only as safe as the least protected app that uses it.</summary>
    private GlobalPolicyState PolicyFor(ClassInfo controller)
    {
        if (!_policies.TryGetValue(controller, out var state))
        {
            _policies[controller] = state = _projects.HostsOf(controller.Project).Min(host =>
            {
                var projects = _projects.WithReferences(host);
                return GlobalPolicy.Find(
                    _context.CSharpFiles.Where(f => !f.IsTestCode && projects.Contains(f.Project)), forControllers: true);
            });
        }

        return state;
    }

    private static bool IsVerb(AttributeSyntax attribute) =>
        attribute.SimpleName() is "HttpGet" or "HttpPost" or "HttpPut" or "HttpDelete" or "HttpPatch" or "HttpHead"
            or "HttpOptions" or "AcceptVerbs";

    private static string VerbOf(AttributeSyntax? attribute) =>
        attribute?.SimpleName() is { } name && name.StartsWith("Http", StringComparison.Ordinal)
            ? name["Http".Length..].ToUpperInvariant()
            : "Any method";

    private static string TemplateOf(AttributeSyntax attribute) =>
        (IsVerb(attribute) || attribute.SimpleName() == "Route")
        && attribute.SimpleName() != "AcceptVerbs"
        && attribute.ArgumentList?.Arguments.FirstOrDefault(a => a.NameEquals is null)?.Expression
            is LiteralExpressionSyntax { Token.Value: string template }
            ? template
            : "";

    /// <summary>Looks from the start of the declaration up to its name.</summary>
    private static bool HasCommentedAuthorize(SyntaxNode declaration, SyntaxToken name) =>
        declaration.DescendantTrivia()
            .TakeWhile(trivia => trivia.SpanStart < name.SpanStart)
            .Any(trivia => trivia.IsKind(SyntaxKind.SingleLineCommentTrivia) && CommentedAuthorize().IsMatch(trivia.ToString()));

    [GeneratedRegex("""^//+\s*\[\s*Authorize\b[^\]]*\]\s*$""")]
    private static partial Regex CommentedAuthorize();
}
