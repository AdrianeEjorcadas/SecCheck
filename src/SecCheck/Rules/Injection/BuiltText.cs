using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Injection;

/// <param name="Text">The fixed parts, with a ? for each value. Only the start, when it is very long.</param>
/// <param name="OpenValues">
/// The values that could contain any text, as far as the scan can tell. Always all of them, and each one once.
/// </param>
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

/// <summary>
/// Works out what a text is made of, and follows variables inside one method and constants everywhere. Each variable is
/// read once, because one that is used twice on each of 30 lines would otherwise be read a billion times.
/// </summary>
internal sealed class BuiltTextReader
{
    private static readonly HashSet<string> SafeMembers = ["Length", "Count", "NewLine", "Empty"];
    private static readonly HashSet<string> SameText =
        ["ToString", "Trim", "TrimStart", "TrimEnd", "ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant"];

    /// <summary>The start of a text tells whether it is SQL. Without a limit, a text that doubles fills the memory.</summary>
    private const int MaxTextLength = 100_000;

    private readonly Dictionary<string, ExpressionSyntax> _constants = [];
    private readonly Dictionary<SyntaxNode, CodeScope> _scopes = [];
    private readonly Dictionary<Variable, BuiltText> _known = [];

    // These three are only for the text that is being read now. A variable can be set to a text with itself in it.
    private readonly HashSet<Variable> _open = [];
    private readonly Dictionary<Variable, (BuiltText Text, HashSet<Variable> Missing)> _partlyKnown = [];
    private HashSet<Variable> _missing = [];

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

    public BuiltText Read(ExpressionSyntax expression)
    {
        StartText();
        return Read(expression, PlaceOf(expression));
    }

    /// <summary>All that a variable is set to in its method, one after the other.</summary>
    public BuiltText ReadVariable(IdentifierNameSyntax name) => Read(name);

    public BuiltText ReadVariable(VariableDeclaratorSyntax variable)
    {
        if (CodeScope.MemberOf(variable) is not { } member)
            return BuiltText.SafeValue;

        StartText();
        var (scope, name) = (ScopeOf(member), variable.Identifier.ValueText);
        return ReadOnce(new Variable(scope, name), scope.ValuesOf(name));
    }

    /// <summary>True when the variable is declared as a string where the scan can see it.</summary>
    public bool IsText(ExpressionSyntax variable) =>
        variable.MemberName() is { } name && ScopeWith(variable, name, PlaceOf(variable))?.IsText(name) == true;

    private void StartText()
    {
        _partlyKnown.Clear();
        _missing = [];
    }

    private BuiltText Read(ExpressionSyntax expression, Place place)
    {
        switch (expression)
        {
            case LiteralExpressionSyntax literal:
                return new BuiltText(literal.Token.ValueText, []);
            case ParenthesizedExpressionSyntax inner:
                return Read(inner.Expression, place);
            case PostfixUnaryExpressionSyntax inner: // value!
                return Read(inner.Operand, place);
            case CastExpressionSyntax cast:
                return CodeScope.IsSafe(cast.Type) ? BuiltText.SafeValue : Read(cast.Expression, place);
            case InterpolatedStringExpressionSyntax text:
                return Join(text.Contents.Select(part => part switch
                {
                    InterpolatedStringTextSyntax fixedPart => new BuiltText(fixedPart.TextToken.ValueText, []),
                    InterpolationSyntax value => Read(value.Expression, place),
                    _ => BuiltText.SafeValue
                }));
            case BinaryExpressionSyntax both when both.IsKind(SyntaxKind.AddExpression):
                return Join(PartsOf(both), place);
            case ConditionalExpressionSyntax:
            case BinaryExpressionSyntax when expression.IsKind(SyntaxKind.CoalesceExpression):
                return Either(ChoicesOf(expression), place);
            case BinaryExpressionSyntax or PrefixUnaryExpressionSyntax: // Can only be a number or true and false.
                return BuiltText.SafeValue;
            case SwitchExpressionSyntax choice:
                return Either(choice.Arms.Select(arm => arm.Expression), place);
            case ThrowExpressionSyntax:
                return BuiltText.SafeValue;
            case InvocationExpressionSyntax call:
                return ReadCall(call, place);
            case IdentifierNameSyntax name:
                return ReadName(name, name.Identifier.ValueText, place);
            case MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } own:
                return ReadName(own, own.Name.Identifier.ValueText, place);
            case MemberAccessExpressionSyntax member:
                return ReadMember(member, place);
            default:
                return new BuiltText("?", [expression]);
        }
    }

    private BuiltText ReadCall(InvocationExpressionSyntax call, Place place)
    {
        var arguments = call.ArgumentList.Arguments.Select(argument => argument.Expression).ToList();
        var receiver = (call.Expression as MemberAccessExpressionSyntax)?.Expression;
        switch (call.MethodName())
        {
            case "nameof":
                return new BuiltText(arguments[0].MemberName() ?? "?", []);
            case "Format" or "Concat" when IsString(receiver):
                return Join(arguments.Select(argument => Read(argument, place)));
            case "Join" when IsString(receiver) && arguments is [_, InvocationExpressionSyntax select]
                && select.MethodName() == "Select"
                && select.ArgumentList.Arguments is [{ Expression: LambdaExpressionSyntax { ExpressionBody: { } item } }]:
                return Read(item, place);
            case "Parse" when receiver is TypeSyntax type && CodeScope.IsSafe(type):
            case "ToString" when arguments is [LiteralExpressionSyntax]: // Text has no format, but dates and numbers do.
                return BuiltText.SafeValue;
            case { } name when receiver is IdentifierNameSyntax { Identifier.ValueText: "Convert" }
                && name.StartsWith("To", StringComparison.Ordinal) && !name.Contains("String") && name != "ToChar":
                return BuiltText.SafeValue;
            case "Replace" when receiver is not null: // Doubling the quotes by hand is not a reliable protection.
                var text = Read(receiver, place);
                return text with { OpenValues = [.. text.OpenValues.Union(Join(arguments, place).OpenValues)] };
            case { } name when receiver is not null && SameText.Contains(name):
                return Read(receiver, place);
            default:
                return new BuiltText("?", [call]);
        }
    }

    private BuiltText ReadMember(MemberAccessExpressionSyntax member, Place place)
    {
        var name = member.Name.Identifier.ValueText;
        if (SafeMembers.Contains(name) || (member.Expression is TypeSyntax type && CodeScope.IsSafe(type)))
            return BuiltText.SafeValue;

        // Settings.Table, where Settings is a class in this scan.
        if (member.Expression.MemberName() is { } owner && _constants.TryGetValue($"{owner}.{name}", out var value))
            return ReadOnce(new Variable(null, $"{owner}.{name}"), [value]);

        // date.Year and id.Value
        return member.Expression is IdentifierNameSyntax variable && IsSafeVariable(variable, place)
            ? BuiltText.SafeValue
            : new BuiltText("?", [member]);
    }

    private BuiltText ReadName(ExpressionSyntax expression, string name, Place place)
    {
        if (ScopeWith(expression, name, place) is not { } scope)
            return new BuiltText("?", [expression]);
        if (scope.IsSafe(name))
            return BuiltText.SafeValue;

        var values = scope.ValuesOf(name);
        return values.Count == 0 ? new BuiltText("?", [expression]) : ReadOnce(new Variable(scope, name), values);
    }

    /// <summary>
    /// Remembers the text of a variable. When a variable around it was left out, that text is not complete, and is only
    /// good for the text that is being read now, which gets the values of the other one anyway.
    /// </summary>
    private BuiltText ReadOnce(Variable variable, IReadOnlyList<ExpressionSyntax> values)
    {
        if (_known.TryGetValue(variable, out var text))
            return text;
        if (_partlyKnown.TryGetValue(variable, out var part))
        {
            _missing.UnionWith(part.Missing);
            return part.Text;
        }

        if (!_open.Add(variable))
        {
            _missing.Add(variable);
            return new BuiltText("", []);
        }

        var missingBefore = _missing;
        _missing = [];
        text = Join(values.Select(value => Read(value, PlaceOf(value))));
        _open.Remove(variable);

        _missing.Remove(variable);
        if (_missing.Count == 0)
            _known[variable] = text;
        else
            _partlyKnown[variable] = (text, _missing);
        missingBefore.UnionWith(_missing);
        _missing = missingBefore;
        return text;
    }

    private bool IsSafeVariable(IdentifierNameSyntax variable, Place place) =>
        ScopeWith(variable, variable.Identifier.ValueText, place)?.IsSafe(variable.Identifier.ValueText) == true;

    /// <summary>The innermost scope that knows the name.</summary>
    private CodeScope? ScopeWith(ExpressionSyntax expression, string name, Place place)
    {
        var scopes = place.Types.Select(ScopeOf);
        if (expression is IdentifierNameSyntax && place.Member is { } member)
            scopes = scopes.Prepend(ScopeOf(member));
        return scopes.FirstOrDefault(scope => scope.Knows(name));
    }

    /// <summary>The same for all parts of an expression, so it is only looked up for the whole one.</summary>
    private static Place PlaceOf(ExpressionSyntax expression) =>
        new(CodeScope.MemberOf(expression), [.. expression.Ancestors().OfType<TypeDeclarationSyntax>()]);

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

    /// <summary>a, b and c for a + b + c, which the parser returns as (a + b) + c.</summary>
    private static Stack<ExpressionSyntax> PartsOf(BinaryExpressionSyntax sum)
    {
        var parts = new Stack<ExpressionSyntax>();
        ExpressionSyntax rest = sum;
        while (rest is BinaryExpressionSyntax both && both.IsKind(SyntaxKind.AddExpression))
        {
            parts.Push(both.Right);
            rest = both.Left;
        }

        parts.Push(rest);
        return parts;
    }

    /// <summary>a, b and c for a ?? b ?? c and for x ? a : y ? b : c.</summary>
    private static List<ExpressionSyntax> ChoicesOf(ExpressionSyntax expression)
    {
        var choices = new List<ExpressionSyntax>();
        while (true)
        {
            switch (expression)
            {
                case BinaryExpressionSyntax either when either.IsKind(SyntaxKind.CoalesceExpression):
                    choices.Add(either.Left);
                    expression = either.Right;
                    break;
                case ConditionalExpressionSyntax choice:
                    choices.Add(choice.WhenTrue);
                    expression = choice.WhenFalse;
                    break;
                default:
                    choices.Add(expression);
                    return choices;
            }
        }
    }

    private BuiltText Join(IEnumerable<ExpressionSyntax> parts, Place place) =>
        Join(parts.Select(part => Read(part, place)));

    private static BuiltText Join(IEnumerable<BuiltText> parts)
    {
        var text = new StringBuilder();
        var values = new List<ExpressionSyntax>();
        var added = new HashSet<ExpressionSyntax>();
        foreach (var part in parts)
        {
            text.Append(part.Text.AsSpan(0, Math.Min(part.Text.Length, MaxTextLength - text.Length)));
            values.AddRange(part.OpenValues.Where(added.Add));
        }

        return new BuiltText(text.ToString(), values);
    }

    /// <summary>One of these. The first stands for the text, and all of them for the values.</summary>
    private BuiltText Either(IEnumerable<ExpressionSyntax> choices, Place place)
    {
        var all = choices.Select(choice => Read(choice, place)).ToList();
        return new BuiltText(all[0].Text, [.. all.SelectMany(choice => choice.OpenValues).Distinct()]);
    }

    private static bool IsString(ExpressionSyntax? type) => type?.ToString() is "string" or "String";

    /// <param name="Scope">Null for a constant that is found by the name of its class.</param>
    private readonly record struct Variable(CodeScope? Scope, string Name);

    private sealed record Place(MemberDeclarationSyntax? Member, IReadOnlyList<TypeDeclarationSyntax> Types);
}
