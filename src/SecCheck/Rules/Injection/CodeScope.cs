using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecCheck.Rules.Injection;

/// <summary>
/// The names in one method, property or class, and what is known about them. The scan does not compile the project, so
/// this only knows what is written in the same place.
/// </summary>
internal sealed class CodeScope
{
    private static readonly HashSet<string> SafeTypeNames =
    [
        "Guid", "DateTime", "DateTimeOffset", "DateOnly", "TimeOnly", "TimeSpan", "Int16", "Int32", "Int64", "Decimal",
        "Double", "Single", "Boolean", "Byte"
    ];

    private readonly HashSet<string> _safe = [];
    private readonly HashSet<string> _open = [];
    private readonly HashSet<string> _text = [];
    private readonly Dictionary<string, List<ExpressionSyntax>> _values = [];

    private CodeScope()
    {
    }

    /// <summary>
    /// The method or property around the node, with its lambdas and local functions. Null for the class around it.
    /// </summary>
    public static MemberDeclarationSyntax? MemberOf(SyntaxNode node) =>
        node.AncestorsAndSelf().OfType<MemberDeclarationSyntax>().FirstOrDefault() switch
        {
            BaseTypeDeclarationSyntax or BaseNamespaceDeclarationSyntax => null,
            var member => member
        };

    public static CodeScope OfMember(MemberDeclarationSyntax member)
    {
        var scope = new CodeScope();
        // The statements of a Program.cs without a class are separate members, but share their variables.
        IEnumerable<SyntaxNode> roots = member is GlobalStatementSyntax
            ? member.Parent!.ChildNodes().OfType<GlobalStatementSyntax>()
            : [member];
        foreach (var node in roots.SelectMany(root => root.DescendantNodes()))
            scope.Add(node);
        return scope;
    }

    public static CodeScope OfType(TypeDeclarationSyntax type)
    {
        var scope = new CodeScope();
        foreach (var parameter in type.ParameterList?.Parameters ?? [])
            scope.AddTyped(parameter.Identifier, parameter.Type);
        foreach (var property in type.Members.OfType<PropertyDeclarationSyntax>())
            scope.AddTyped(property.Identifier, property.Type);
        foreach (var field in type.Members.OfType<FieldDeclarationSyntax>())
        {
            foreach (var variable in field.Declaration.Variables)
            {
                if (variable.Initializer is { } start && IsFixed(field))
                    scope.AddValue(variable.Identifier.ValueText, start.Value);
                else
                    scope.AddTyped(variable.Identifier, field.Declaration.Type);
            }
        }

        return scope;
    }

    /// <summary>True for a field that keeps the value from its declaration.</summary>
    public static bool IsFixed(FieldDeclarationSyntax field) =>
        field.Modifiers.Any(SyntaxKind.ConstKeyword) || field.Modifiers.Any(SyntaxKind.ReadOnlyKeyword);

    /// <summary>True for types whose text can never contain a quote or a space followed by a command.</summary>
    public static bool IsSafe(TypeSyntax? type) => type switch
    {
        NullableTypeSyntax nullable => IsSafe(nullable.ElementType),
        PredefinedTypeSyntax simple => simple.Keyword.Kind()
            is not (SyntaxKind.StringKeyword or SyntaxKind.ObjectKeyword or SyntaxKind.CharKeyword),
        null => false,
        _ => SafeTypeNames.Contains(type.SimpleName())
    };

    public bool Knows(string name) => IsSafe(name) || _open.Contains(name) || _values.ContainsKey(name);

    public bool IsText(string name) => _text.Contains(name);

    public bool IsSafe(string name) => _safe.Contains(name) && !_open.Contains(name);

    /// <summary>Everything that the variable is set to, or nothing when that is not all in this place.</summary>
    public IReadOnlyList<ExpressionSyntax> ValuesOf(string name) =>
        !_open.Contains(name) && _values.TryGetValue(name, out var values) ? values : [];

    private void Add(SyntaxNode node)
    {
        switch (node)
        {
            case ParameterSyntax parameter:
                if (IsIndexInSelect(parameter))
                    _safe.Add(parameter.Identifier.ValueText);
                else
                    AddTyped(parameter.Identifier, parameter.Type);
                break;
            case ForEachStatementSyntax loop:
                AddTyped(loop.Identifier, loop.Type);
                break;
            case SingleVariableDesignationSyntax found: // "out int id" and "is string text"
                AddTyped(found.Identifier, found.Parent switch
                {
                    DeclarationExpressionSyntax declaration => declaration.Type,
                    DeclarationPatternSyntax pattern => pattern.Type,
                    _ => null
                });
                break;
            case VariableDeclaratorSyntax { Parent: VariableDeclarationSyntax declaration } variable:
                if (IsBuiltIn(declaration.Type))
                    _text.Add(variable.Identifier.ValueText);
                if (IsSafe(declaration.Type))
                    _safe.Add(variable.Identifier.ValueText);
                else if (variable.Initializer is { } start)
                    AddValue(variable.Identifier.ValueText, start.Value);
                break;
            case AssignmentExpressionSyntax { Left: IdentifierNameSyntax target } assignment:
                AddValue(target.Identifier.ValueText, assignment.Right);
                break;
            case ArgumentSyntax { RefKindKeyword.RawKind: not 0, Expression: IdentifierNameSyntax filled }:
                _open.Add(filled.Identifier.ValueText);
                break;
        }
    }

    private void AddTyped(SyntaxToken name, TypeSyntax? type)
    {
        (IsSafe(type) ? _safe : _open).Add(name.ValueText);
        if (IsBuiltIn(type))
            _text.Add(name.ValueText);
    }

    /// <summary>True for string and int, but not for a list of them.</summary>
    private static bool IsBuiltIn(TypeSyntax? type) =>
        type is PredefinedTypeSyntax or NullableTypeSyntax { ElementType: PredefinedTypeSyntax };

    private void AddValue(string name, ExpressionSyntax value)
    {
        if (!_values.TryGetValue(name, out var values))
            _values[name] = values = [];
        values.Add(value);
    }

    /// <summary>The i in <c>ids.Select((id, i) => $"@p{i}")</c>, the usual way to make a list of parameters.</summary>
    private static bool IsIndexInSelect(ParameterSyntax parameter) =>
        parameter.Parent is ParameterListSyntax { Parent: ParenthesizedLambdaExpressionSyntax lambda } list
        && list.Parameters.IndexOf(parameter) == 1
        && lambda.Parent?.Parent?.Parent is InvocationExpressionSyntax call
        && call.MethodName() == "Select";
}
