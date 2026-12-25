using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Injection;

/// <param name="Text">The fixed parts, with a ? for each value.</param>
/// <param name="OpenValues">The values that could contain any text, as far as the scan can tell.</param>
internal sealed record BuiltText(string Text, IReadOnlyList<ExpressionSyntax> OpenValues)
{
    public static readonly BuiltText SafeValue = new("?", []);

    /// <summary>For a message. Only names, because a text inside the expression could be a secret.</summary>
    public static string Describe(IReadOnlyList<ExpressionSyntax> values)
    {
        var names = values.Select(NameOf).Distinct().ToList();
        return names.Count switch
        {
            1 => names[0],
            <= 3 => $"{string.Join(", ", names[..^1])} and {names[^1]}",
            _ => $"{names[0]}, {names[1]} and {names.Count - 2} more values"
        };
    }

    private static string NameOf(ExpressionSyntax value) => value switch
    {
        IdentifierNameSyntax name => name.Identifier.ValueText,
        MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } own => own.Name.Identifier.ValueText,
        MemberAccessExpressionSyntax member => $"{NameOf(member.Expression)}.{member.Name.Identifier.ValueText}",
        InvocationExpressionSyntax call when call.MethodName() is { } method => $"{method}()",
        ElementAccessExpressionSyntax element => $"{NameOf(element.Expression)}[]",
        AwaitExpressionSyntax wait => NameOf(wait.Expression),
        _ => "a value"
    };
}

/// <summary>Works out what a text is made of, and follows variables inside one method and constants everywhere.</summary>
internal sealed class BuiltTextReader
{
    private static readonly HashSet<string> SafeMembers = ["Length", "Count", "NewLine", "Empty"];
    private static readonly HashSet<string> SameText =
        ["ToString", "Trim", "TrimStart", "TrimEnd", "ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant"];

    private readonly Dictionary<string, ExpressionSyntax> _constants = [];
    private readonly Dictionary<SyntaxNode, CodeScope> _scopes = [];

    public BuiltTextReader(ScanContext context)
    {
        var fields =
            from file in context.CSharpFiles
            from field in file.Root.DescendantNodes().OfType<FieldDeclarationSyntax>()
            where CodeScope.IsFixed(field) && field.Parent is TypeDeclarationSyntax
            from variable in field.Declaration.Variables
            where variable.Initializer is not null
            select (Name: $"{((TypeDeclarationSyntax)field.Parent!).Identifier.ValueText}.{variable.Identifier.ValueText}",
                variable.Initializer!.Value);
        foreach (var (name, value) in fields)
            _constants.TryAdd(name, value);
    }

    public BuiltText Read(ExpressionSyntax expression) => Read(expression, []);

    /// <summary>All that a variable is set to in its method, one after the other.</summary>
    public BuiltText ReadVariable(IdentifierNameSyntax name) => Read(name, []);

    public BuiltText ReadVariable(VariableDeclaratorSyntax variable) =>
        CodeScope.MemberOf(variable) is { } member
            ? Join(ScopeOf(member).ValuesOf(variable.Identifier.ValueText), [])
            : BuiltText.SafeValue;

    /// <summary>True when the variable is declared as a string where the scan can see it.</summary>
    public bool IsText(ExpressionSyntax variable) =>
        variable.MemberName() is { } name && ScopeWith(variable, name)?.IsText(name) == true;

    /// <param name="open">What is being read already, because a variable can be set to a text with itself in it.</param>
    private BuiltText Read(ExpressionSyntax expression, HashSet<string> open)
    {
        switch (expression)
        {
            case LiteralExpressionSyntax literal:
                return new BuiltText(literal.Token.ValueText, []);
            case ParenthesizedExpressionSyntax inner:
                return Read(inner.Expression, open);
            case PostfixUnaryExpressionSyntax inner: // value!
                return Read(inner.Operand, open);
            case CastExpressionSyntax cast:
                return CodeScope.IsSafe(cast.Type) ? BuiltText.SafeValue : Read(cast.Expression, open);
            case InterpolatedStringExpressionSyntax text:
                return Join(text.Contents.Select(part => part switch
                {
                    InterpolatedStringTextSyntax fixedPart => new BuiltText(fixedPart.TextToken.ValueText, []),
                    InterpolationSyntax value => Read(value.Expression, open),
                    _ => BuiltText.SafeValue
                }));
            case BinaryExpressionSyntax both when both.IsKind(SyntaxKind.AddExpression):
                return Join([Read(both.Left, open), Read(both.Right, open)]);
            case BinaryExpressionSyntax either when either.IsKind(SyntaxKind.CoalesceExpression):
                return Either([either.Left, either.Right], open);
            case BinaryExpressionSyntax or PrefixUnaryExpressionSyntax: // Can only be a number or true and false.
                return BuiltText.SafeValue;
            case ConditionalExpressionSyntax choice:
                return Either([choice.WhenTrue, choice.WhenFalse], open);
            case SwitchExpressionSyntax choice:
                return Either(choice.Arms.Select(arm => arm.Expression), open);
            case ThrowExpressionSyntax:
                return BuiltText.SafeValue;
            case InvocationExpressionSyntax call:
                return ReadCall(call, open);
            case IdentifierNameSyntax name:
                return ReadName(name, name.Identifier.ValueText, open);
            case MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } own:
                return ReadName(own, own.Name.Identifier.ValueText, open);
            case MemberAccessExpressionSyntax member:
                return ReadMember(member, open);
            default:
                return new BuiltText("?", [expression]);
        }
    }

    private BuiltText ReadCall(InvocationExpressionSyntax call, HashSet<string> open)
    {
        var arguments = call.ArgumentList.Arguments.Select(argument => argument.Expression).ToList();
        var receiver = (call.Expression as MemberAccessExpressionSyntax)?.Expression;
        switch (call.MethodName())
        {
            case "nameof":
                return new BuiltText(arguments[0].MemberName() ?? "?", []);
            case "Format" or "Concat" when IsString(receiver):
                return Join(arguments.Select(argument => Read(argument, open)));
            case "Join" when IsString(receiver) && arguments is [_, InvocationExpressionSyntax select]
                && select.MethodName() == "Select"
                && select.ArgumentList.Arguments is [{ Expression: LambdaExpressionSyntax { ExpressionBody: { } item } }]:
                return Read(item, open);
            case "Parse" when receiver is TypeSyntax type && CodeScope.IsSafe(type):
            case "ToString" when arguments is [LiteralExpressionSyntax]: // Text has no format, but dates and numbers do.
                return BuiltText.SafeValue;
            case { } name when receiver is IdentifierNameSyntax { Identifier.ValueText: "Convert" }
                && name.StartsWith("To", StringComparison.Ordinal) && !name.Contains("String") && name != "ToChar":
                return BuiltText.SafeValue;
            case "Replace" when receiver is not null: // Doubling the quotes by hand is not a reliable protection.
                var text = Read(receiver, open);
                return text with { OpenValues = [.. text.OpenValues, .. Join(arguments, open).OpenValues] };
            case { } name when receiver is not null && SameText.Contains(name):
                return Read(receiver, open);
            default:
                return new BuiltText("?", [call]);
        }
    }

    private BuiltText ReadMember(MemberAccessExpressionSyntax member, HashSet<string> open)
    {
        var name = member.Name.Identifier.ValueText;
        if (SafeMembers.Contains(name) || (member.Expression is TypeSyntax type && CodeScope.IsSafe(type)))
            return BuiltText.SafeValue;

        // Settings.Table, where Settings is a class in this scan.
        if (member.Expression.MemberName() is { } owner && _constants.TryGetValue($"{owner}.{name}", out var value)
            && open.Add($"{owner}.{name}"))
        {
            var text = Read(value, open);
            open.Remove($"{owner}.{name}");
            return text;
        }

        // date.Year and id.Value
        return member.Expression is IdentifierNameSyntax variable && IsSafeVariable(variable)
            ? BuiltText.SafeValue
            : new BuiltText("?", [member]);
    }

    private BuiltText ReadName(ExpressionSyntax expression, string name, HashSet<string> open)
    {
        if (ScopeWith(expression, name) is not { } scope)
            return new BuiltText("?", [expression]);
        if (scope.IsSafe(name))
            return BuiltText.SafeValue;

        var values = scope.ValuesOf(name);
        if (values.Count == 0)
            return new BuiltText("?", [expression]);
        if (!open.Add(name))
            return new BuiltText("", []);

        var text = Join(values, open);
        open.Remove(name);
        return text;
    }

    private bool IsSafeVariable(IdentifierNameSyntax variable) =>
        ScopeWith(variable, variable.Identifier.ValueText)?.IsSafe(variable.Identifier.ValueText) == true;

    /// <summary>The innermost place that knows the name.</summary>
    private CodeScope? ScopeWith(ExpressionSyntax expression, string name)
    {
        var scopes = expression.Ancestors().OfType<TypeDeclarationSyntax>().Select(ScopeOf);
        if (expression is IdentifierNameSyntax && CodeScope.MemberOf(expression) is { } member)
            scopes = scopes.Prepend(ScopeOf(member));
        return scopes.FirstOrDefault(scope => scope.Knows(name));
    }

    private CodeScope ScopeOf(MemberDeclarationSyntax place)
    {
        SyntaxNode key = place is GlobalStatementSyntax ? place.Parent! : place;
        if (!_scopes.TryGetValue(key, out var scope))
        {
            _scopes[key] = scope = place is TypeDeclarationSyntax type
                ? CodeScope.OfType(type)
                : CodeScope.OfMember(place);
        }

        return scope;
    }

    private BuiltText Join(IEnumerable<ExpressionSyntax> parts, HashSet<string> open) =>
        Join(parts.Select(part => Read(part, open)));

    private static BuiltText Join(IEnumerable<BuiltText> parts)
    {
        var all = parts.ToList();
        return new BuiltText(string.Concat(all.Select(part => part.Text)), [.. all.SelectMany(part => part.OpenValues)]);
    }

    /// <summary>One of these. The first stands for the text, and all of them for the values.</summary>
    private BuiltText Either(IEnumerable<ExpressionSyntax> choices, HashSet<string> open)
    {
        var all = choices.Select(choice => Read(choice, open)).ToList();
        return new BuiltText(all[0].Text, [.. all.SelectMany(choice => choice.OpenValues)]);
    }

    private static bool IsString(ExpressionSyntax? type) => type?.ToString() is "string" or "String";
}
