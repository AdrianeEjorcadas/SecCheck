using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

/// <summary>
/// Finds endpoints such as <c>app.MapGet("/cars", ...)</c>. What protects them can be on the endpoint, on its handler, on
/// a group around it, or where the method that adds it is called.
/// </summary>
internal sealed partial class MinimalEndpointFinder
{
    private static readonly Dictionary<string, string> Verbs = new()
    {
        ["MapGet"] = "GET", ["MapPost"] = "POST", ["MapPut"] = "PUT", ["MapDelete"] = "DELETE", ["MapPatch"] = "PATCH",
        ["MapMethods"] = "Any method", ["Map"] = "Any method", ["MapFallback"] = "Fallback"
    };

    private static readonly HashSet<string> RouteBuilders = ["WebApplication", "IEndpointRouteBuilder", "RouteGroupBuilder"];

    /// <summary>These add endpoints whose code is in a package.</summary>
    private static readonly HashSet<string> FromPackages =
    [
        "MapHub", "MapBlazorHub", "MapGrpcService", "MapIdentityApi", "MapHealthChecks", "MapReverseProxy", "MapGraphQL",
        "MapRazorPages", "MapRazorComponents", "MapMetrics", "MapPrometheusScrapingEndpoint"
    ];

    private static readonly string[] Hints = ["Auth", "Permission", "ApiKey", "RequiredScope", "RequireRole", "RequireClaim"];

    private readonly ScanContext _context;
    private readonly ProjectMap _projects;
    private readonly ILookup<string, InvocationExpressionSyntax> _calls;
    private readonly ILookup<string, MethodDeclarationSyntax> _methods;
    private readonly ILookup<string, LocalFunctionStatementSyntax> _localFunctions;
    private readonly Dictionary<string, GlobalPolicyState> _policies = [];

    private MinimalEndpointFinder(ScanContext context, ProjectMap projects)
    {
        _context = context;
        _projects = projects;
        var nodes = context.CSharpFiles.Where(file => !file.IsTestCode)
            .SelectMany(file => file.Root.DescendantNodes()).ToList();
        _calls = nodes.OfType<InvocationExpressionSyntax>().ToLookup(call => call.MethodName() ?? "");
        _methods = nodes.OfType<MethodDeclarationSyntax>().ToLookup(method => method.Identifier.ValueText);
        _localFunctions = nodes.OfType<LocalFunctionStatementSyntax>().ToLookup(local => local.Identifier.ValueText);
    }

    public static IEnumerable<Endpoint> Find(ScanContext context, ProjectMap projects)
    {
        var finder = new MinimalEndpointFinder(context, projects);
        return
            from file in context.CSharpFiles
            where !file.IsTestCode
            from call in file.Root.DescendantNodes().OfType<InvocationExpressionSyntax>()
            let endpoint = finder.Read(file, call)
            where endpoint is not null
            select endpoint;
    }

    private Endpoint? Read(CSharpFile file, InvocationExpressionSyntax call)
    {
        if (call.Expression is not MemberAccessExpressionSyntax { Expression: var builder } target)
            return null;

        var name = target.Name.Identifier.ValueText;
        if (FromPackages.Contains(name))
        {
            NotePackage(file, call, builder, name);
            return null;
        }

        var isDescription = name == "MapOpenApi";
        var arguments = call.ArgumentList.Arguments;
        if (!isDescription && (!Verbs.ContainsKey(name) || arguments.Count < (name == "MapFallback" ? 1 : 2)))
            return null;

        var handler = isDescription ? null : arguments[^1].Expression;
        var addsEndpoint = name == "Map" ? AddsEndpoint(target, arguments) : true;
        if (addsEndpoint == false || name is "Map" or "MapFallback" && OnlyRefuses(handler!))
            return null;

        var ways = WaysTo(call, builder, handler);
        var path = arguments.Count > 1 ? TextOf(arguments[0].Expression) : "";
        var route = isDescription ? "/openapi" : Combine(ways[0].Prefix, path);
        var verb = isDescription ? "GET" : Verbs[name];
        if (addsEndpoint is null)
        {
            if (Judge(file, $"{verb} {route}", ways) is Access.Undecided or Access.AuthorizeIgnored)
                _context.AddLimit($"{file.File.RelativePath}: {verb} {route}: the scan cannot see whether this Map adds an endpoint");
            return null;
        }

        return new Endpoint(
            file, CSharpFile.LineOf(target.Name), verb, route, Controller: "", handler?.MemberName() ?? "",
            Judge(file, $"{verb} {route}", ways), HasCommentedLogin(call))
        {
            IsMinimal = true,
            IsDescription = isDescription,
            IsDevelopmentOnly = ways.All(way => way.IsDevelopmentOnly)
        };
    }

    /// <summary>
    /// Whether Map adds an endpoint. It can also add a separate pipeline, or belong to something else, such as an object
    /// mapper. Null when the scan cannot see which.
    /// </summary>
    private bool? AddsEndpoint(MemberAccessExpressionSyntax target, SeparatedSyntaxList<ArgumentSyntax> arguments)
    {
        if (target.Name is GenericNameSyntax || arguments.Count != 2)
            return false;

        var (route, handler) = (arguments[0].Expression, arguments[1].Expression);
        var isText = route.IsKind(SyntaxKind.StringLiteralExpression) || route is InterpolatedStringExpressionSyntax;
        return MapHandler.KindOf(handler, [.. MethodsFor(handler).Select(method => method.Parameters)]) switch
        {
            MapHandlerKind.Pipeline or MapHandlerKind.None => false,
            MapHandlerKind.Endpoint when IsRouteBuilder(target.Expression) || TextOf(route).StartsWith('/') => true,
            MapHandlerKind.Unclear when !isText && !IsRouteBuilder(target.Expression) => false, // mapper.Map(source, target)
            _ => null
        };
    }

    private static bool IsRouteBuilder(ExpressionSyntax builder) => builder switch
    {
        InvocationExpressionSyntax call => call.MethodName() == "Build" || call.CallChain().Contains("MapGroup"),
        IdentifierNameSyntax { Identifier.ValueText: var name } => Declaration(builder, name) switch
        {
            ParameterSyntax { Type: { } type } => RouteBuilders.Contains(type.SimpleName()),
            VariableDeclaratorSyntax { Initializer.Value: InvocationExpressionSyntax value } => IsRouteBuilder(value),
            _ => false
        },
        _ => false
    };

    /// <summary><c>() => Results.NotFound()</c>: everyone gets the same answer, so there is nothing to protect.</summary>
    private static bool OnlyRefuses(ExpressionSyntax handler) =>
        handler is LambdaExpressionSyntax { ExpressionBody: InvocationExpressionSyntax answer }
        && answer.Expression is MemberAccessExpressionSyntax { Name.Identifier.ValueText: "NotFound" } method
        && method.Expression.MemberName() is "Results" or "TypedResults"
        && answer.ArgumentList.DescendantNodes().OfType<SimpleNameSyntax>().All(name => name.Parent is NameEqualsSyntax);

    private void NotePackage(CSharpFile file, InvocationExpressionSyntax call, ExpressionSyntax builder, string name)
    {
        if (Judge(file, name, WaysTo(call, builder, handler: null)) == Access.Undecided)
            _context.AddLimit($"{file.File.RelativePath}: {name} adds endpoints from a package. Check yourself who can call them");
    }

    private List<Way> WaysTo(InvocationExpressionSyntax call, ExpressionSyntax builder, ExpressionSyntax? handler)
    {
        var own = MarksAfter(call) | MarksOf(handler);
        if (call.Parent is EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax variable })
            own |= MarksOnVariable(variable, variable.Identifier.ValueText);

        var isDevelopmentOnly = call.IsDevelopmentOnly();
        return
        [
            .. WaysThrough(builder, [call], [], [])
                .Select(way => way with
                {
                    Levels = [own, .. way.Levels],
                    IsDevelopmentOnly = way.IsDevelopmentOnly || isDevelopmentOnly
                })
        ];
    }

    private Access Judge(CSharpFile file, string endpoint, List<Way> ways)
    {
        var access = ways.Select(way => AccessOf(way.Levels)).ToList();
        if (access.Contains(Access.AuthorizeIgnored))
            return Access.AuthorizeIgnored;

        // A policy only fills in where nothing was decided.
        if (access.Contains(Access.Undecided) || access.Contains(Access.Unknown))
        {
            switch (PolicyFor(file.Project))
            {
                case GlobalPolicyState.RequiresLogin:
                    return access.Contains(Access.Public) ? Access.Public : Access.RequiresLogin;
                case GlobalPolicyState.Unclear:
                    Note("a fallback policy exists, but it is unclear whether it requires a login");
                    return Access.Unknown;
            }
        }

        if (access.Contains(Access.Undecided))
            return Access.Undecided;
        if (access.Contains(Access.Public))
            return Access.Public;
        if (access.Contains(Access.RequiresLogin))
            return Access.RequiresLogin;

        Note(ways.Any(way => way.IsNeverCalled)
            ? "the scan cannot see where the method that adds it is called"
            : "it uses an authorization method whose code is not in this folder");
        return Access.Unknown;

        void Note(string reason) => _context.AddLimit($"{file.File.RelativePath}: {endpoint}: {reason}");
    }

    /// <param name="levels">The endpoint itself first, then each group around it.</param>
    private static Access AccessOf(IReadOnlyList<Marks> levels)
    {
        foreach (var level in levels)
        {
            if (level.HasFlag(Marks.Anonymous)) // Beats every login, also one that is closer to the endpoint.
                return Access.Public;
            if (level.HasFlag(Marks.Login))
                return levels.Any(l => l.HasFlag(Marks.Anonymous)) ? Access.AuthorizeIgnored : Access.RequiresLogin;
        }

        return levels.Any(level => level.HasFlag(Marks.Unclear)) ? Access.Unknown : Access.Undecided;
    }

    private GlobalPolicyState PolicyFor(DotNetProject? project)
    {
        var key = project?.File.FullPath ?? "";
        if (!_policies.TryGetValue(key, out var state))
        {
            _policies[key] = state = _projects.HostsOf(project).Min(host =>
            {
                var projects = _projects.WithReferences(host);
                return GlobalPolicy.Find(
                    _context.CSharpFiles.Where(f => !f.IsTestCode && projects.Contains(f.Project)), forControllers: false);
            });
        }

        return state;
    }

    /// <summary>
    /// Follows a builder back to the app: through groups, variables, and the calls of the method that has it as a
    /// parameter. There is one way for each such call.
    /// </summary>
    /// <param name="used">The nodes on the way so far, to see whether a method returns one of them.</param>
    private IEnumerable<Way> WaysThrough(
        ExpressionSyntax builder, List<SyntaxNode> used, HashSet<SyntaxNode> open, List<Marks> levels)
    {
        var prefix = "";
        var marks = Marks.None;
        levels = [.. levels];
        while (builder is InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax step } call)
        {
            marks |= MarksOf(call);
            if (step.Name.Identifier.ValueText == "MapGroup")
            {
                prefix = Combine(TextOf(call.ArgumentList.Arguments.FirstOrDefault()?.Expression), prefix);
                levels.Add(marks);
                marks = Marks.None;
            }

            builder = step.Expression;
        }

        levels.Add(marks);
        if (builder is not IdentifierNameSyntax { Identifier.ValueText: var name } || Declaration(builder, name) is not { } found
            || !open.Add(found))
            return [new Way(prefix, levels, false)];

        used.Add(found);
        switch (found)
        {
            case VariableDeclaratorSyntax { Initializer.Value: var value } variable:
                levels.Add(MarksOnVariable(variable, name));
                return WaysThrough(value, used, open, levels).Select(way => way with { Prefix = Combine(way.Prefix, prefix) });

            case ParameterSyntax { Parent.Parent: MethodDeclarationSyntax method } parameter:
                levels.Add(MarksOnVariable(parameter, name));
                var returned = Returns(method, used, name);
                List<Way> ways =
                [
                    .. from call in _calls[method.Identifier.ValueText]
                       let given = GivenTo(parameter, method, call)
                       where given is not null && !method.Contains(call)
                       from way in WaysThrough(
                           given, [], [.. open], returned ? [.. levels, MarksAfter(call)] : levels)
                       select way with
                       {
                           IsDevelopmentOnly = way.IsDevelopmentOnly || call.IsDevelopmentOnly()
                       }
                ];
                // With a different route for each call, only the shared end names the endpoint.
                var start = ways.Select(way => way.Prefix).Distinct().ToList() is [var same] ? same : "";
                return ways.Count > 0
                    ? ways.Select(way => way with { Prefix = Combine(start, prefix) })
                    : [new Way(prefix, [.. levels, Marks.Unclear], false, IsNeverCalled: true)];

            default:
                return [new Way(prefix, levels, false)];
        }
    }

    /// <summary>The variable or parameter with this name around the expression, or null for a field and the like.</summary>
    private static SyntaxNode? Declaration(SyntaxNode expression, string name)
    {
        foreach (var place in expression.Ancestors())
        {
            SyntaxNode? found = place switch
            {
                BlockSyntax block => block.Statements.OfType<LocalDeclarationStatementSyntax>()
                    .SelectMany(s => s.Declaration.Variables).FirstOrDefault(v => v.Identifier.ValueText == name),
                CompilationUnitSyntax unit => unit.Members.OfType<GlobalStatementSyntax>()
                    .Select(s => s.Statement).OfType<LocalDeclarationStatementSyntax>()
                    .SelectMany(s => s.Declaration.Variables).FirstOrDefault(v => v.Identifier.ValueText == name),
                BaseMethodDeclarationSyntax method =>
                    method.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.ValueText == name),
                LocalFunctionStatementSyntax local =>
                    local.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.ValueText == name),
                ParenthesizedLambdaExpressionSyntax lambda =>
                    lambda.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.ValueText == name),
                SimpleLambdaExpressionSyntax lambda when lambda.Parameter.Identifier.ValueText == name => lambda.Parameter,
                _ => null
            };
            if (found is not null)
                return found;
        }

        return null;
    }

    /// <summary>What a call puts into the parameter: <c>app</c> for both <c>app.MapCars()</c> and <c>Cars.MapCars(app)</c>.</summary>
    private ExpressionSyntax? GivenTo(ParameterSyntax parameter, MethodDeclarationSyntax method, InvocationExpressionSyntax call)
    {
        var index = method.ParameterList.Parameters.IndexOf(parameter);
        var receiver = (call.Expression as MemberAccessExpressionSyntax)?.Expression;
        var owner = (method.Parent as TypeDeclarationSyntax)?.Identifier.ValueText;
        var isOnOwner = receiver is null || receiver.MemberName() == owner;

        if (method.ParameterList.Parameters[0].Modifiers.Any(SyntaxKind.ThisKeyword) && !isOnOwner)
            index--;
        else if (!isOnOwner && _methods[method.Identifier.ValueText].Any(other =>
            receiver is not null && other != method && (other.Parent as TypeDeclarationSyntax)?.Identifier.ValueText == receiver.MemberName()))
            return null; // Another class with a method of the same name.

        return index < 0 ? receiver : call.ArgumentList.Arguments.ElementAtOrDefault(index)?.Expression;
    }

    /// <summary>
    /// True when the method gives back the endpoint or its group, so that <c>app.MapCars().RequireAuthorization()</c>
    /// protects it.
    /// </summary>
    private static bool Returns(MethodDeclarationSyntax method, List<SyntaxNode> used, string parameter)
    {
        var names = used.OfType<VariableDeclaratorSyntax>().Select(v => v.Identifier.ValueText).ToHashSet();
        return method.DescendantNodes().OfType<ReturnStatementSyntax>().Select(statement => statement.Expression)
            .Append(method.ExpressionBody?.Expression)
            .OfType<ExpressionSyntax>()
            .Any(result => used.Any(result.Contains)
                || result.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>()
                    .Any(id => id.Identifier.ValueText != parameter && names.Contains(id.Identifier.ValueText)));
    }

    /// <summary><c>.RequireAuthorization()</c> and similar after a call.</summary>
    private Marks MarksAfter(InvocationExpressionSyntax call)
    {
        var marks = Marks.None;
        while (call.Parent is MemberAccessExpressionSyntax { Parent: InvocationExpressionSyntax next })
        {
            marks |= MarksOf(next);
            call = next;
        }

        return marks;
    }

    /// <summary>A separate <c>group.RequireAuthorization();</c>. Not <c>group.MapGet(...).RequireAuthorization()</c>.</summary>
    private Marks MarksOnVariable(SyntaxNode declaration, string name)
    {
        var place = declaration.Ancestors().First(n => n is BlockSyntax or BaseMethodDeclarationSyntax or CompilationUnitSyntax);
        return place.DescendantNodes().OfType<IdentifierNameSyntax>()
            .Where(id => id.Identifier.ValueText == name)
            .Select(id => id.Parent is MemberAccessExpressionSyntax { Parent: InvocationExpressionSyntax first } member
                && member.Expression == id && first.MethodName()?.StartsWith("Map", StringComparison.Ordinal) == false
                    ? MarksOf(first) | MarksAfter(first)
                    : Marks.None)
            .Aggregate(Marks.None, (all, next) => all | next);
    }

    private Marks MarksOf(InvocationExpressionSyntax call)
    {
        var name = call.MethodName() ?? "";
        switch (name)
        {
            case "RequireAuthorization":
                return Marks.Login;
            case "AllowAnonymous":
                return Marks.Anonymous;
            case "WithMetadata":
                return call.ArgumentList.DescendantNodes().OfType<ObjectCreationExpressionSyntax>()
                    .Select(created => MarkOf(created.Type.SimpleName()))
                    .Aggregate(Marks.None, (all, next) => all | next);
        }

        // app.UseAuthorization() only makes the decisions of the endpoints work. It does not close any endpoint.
        if (name.StartsWith("Map", StringComparison.Ordinal) || name.StartsWith("Use", StringComparison.Ordinal))
            return Marks.None;

        // An own extension method, such as RequireAdmin(). What it does to other endpoints does not count.
        if (_methods.Contains(name))
        {
            return _methods[name]
                .SelectMany(method => method.DescendantNodes().OfType<InvocationExpressionSyntax>(), (method, inner) => (method, inner))
                .Where(x => x.inner.MethodName() is "RequireAuthorization" or "AllowAnonymous"
                    && !x.inner.CallChain().Any(step => step.StartsWith("Map", StringComparison.Ordinal))
                    && x.inner.DescendantNodes().OfType<IdentifierNameSyntax>().First().Identifier.ValueText
                        == x.method.ParameterList.Parameters.FirstOrDefault()?.Identifier.ValueText)
                .Select(x => MarksOf(x.inner)).Aggregate(Marks.None, (all, next) => all | next);
        }

        var text = name == "AddEndpointFilter" ? call.ToString() : name;
        return Hints.Any(hint => text.Contains(hint, StringComparison.Ordinal)) ? Marks.Unclear : Marks.None;
    }

    /// <summary>[Authorize] and [AllowAnonymous] on a lambda, or on the method that is used as the handler.</summary>
    private Marks MarksOf(ExpressionSyntax? handler)
    {
        IEnumerable<AttributeListSyntax> lists = handler switch
        {
            LambdaExpressionSyntax lambda => lambda.AttributeLists,
            _ => MethodsFor(handler).SelectMany(method => method.Attributes)
        };
        return lists.SelectMany(list => list.Attributes).Select(attribute => MarkOf(attribute.SimpleName()))
            .Aggregate(Marks.None, (all, next) => all | next);
    }

    /// <summary>The methods that a handler such as <c>Save</c> or <c>Cars.All</c> can mean. Empty for a lambda.</summary>
    private IEnumerable<(SyntaxList<AttributeListSyntax> Attributes, ParameterListSyntax Parameters)> MethodsFor(
        ExpressionSyntax? handler)
    {
        return handler switch
        {
            IdentifierNameSyntax { Identifier.ValueText: var name } =>
                _localFunctions[name].Where(local => local.SyntaxTree == handler.SyntaxTree)
                    .Select(local => (local.AttributeLists, local.ParameterList))
                    .Concat(In(TypeAround(handler), name)),
            MemberAccessExpressionSyntax member => In(member.Expression.MemberName(), member.Name.Identifier.ValueText),
            _ => []
        };

        IEnumerable<(SyntaxList<AttributeListSyntax>, ParameterListSyntax)> In(string? type, string name) =>
            _methods[name].Where(method => TypeAround(method) == type)
                .Select(method => (method.AttributeLists, method.ParameterList));
    }

    private static string? TypeAround(SyntaxNode node) =>
        node.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.ValueText;

    private static Marks MarkOf(string attribute) => SyntaxHelpers.WithoutSuffix(attribute, "Attribute") switch
    {
        "Authorize" => Marks.Login,
        "AllowAnonymous" => Marks.Anonymous,
        _ => Marks.None
    };

    private static string TextOf(ExpressionSyntax? route) =>
        route is LiteralExpressionSyntax { Token.Value: string text } ? text : "{?}";

    private static string Combine(string start, string end) =>
        end.Trim('/').Length > 0 ? $"{start.TrimEnd('/')}/{end.TrimStart('/')}" : start.Length > 0 ? start : "/";

    /// <summary>A comment in the statement, or directly after it, as when only the last line was switched off.</summary>
    private static bool HasCommentedLogin(InvocationExpressionSyntax call)
    {
        if (call.Ancestors().OfType<StatementSyntax>().FirstOrDefault() is not { } statement)
            return false;

        var handler = call.ArgumentList.Span;
        var inside = statement.DescendantTrivia().Where(trivia => !handler.Contains(trivia.Span));
        var after = statement.GetLastToken().GetNextToken(includeZeroWidth: true).LeadingTrivia
            .Where(trivia => trivia.IsKind(SyntaxKind.SingleLineCommentTrivia)).Take(1);
        return inside.Concat(after).Any(trivia =>
            trivia.IsKind(SyntaxKind.SingleLineCommentTrivia) && CommentedLogin().IsMatch(trivia.ToString()));
    }

    [GeneratedRegex("""^//+\s*\.\s*RequireAuthorization\s*\(""")]
    private static partial Regex CommentedLogin();

    [Flags]
    private enum Marks
    {
        None = 0,
        Login = 1,
        Anonymous = 2,
        Unclear = 4
    }

    /// <summary>One way from the app to an endpoint. A method that is called twice adds its endpoints twice.</summary>
    private sealed record Way(
        string Prefix, IReadOnlyList<Marks> Levels, bool IsDevelopmentOnly, bool IsNeverCalled = false);
}
