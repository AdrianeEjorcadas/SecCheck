using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Injection;

public sealed class CommandInjectionRule : IRule
{
    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "sh", "bash", "zsh"
    };

    public RuleInfo Info { get; } = new(
        "INJ002",
        "Command built from text",
        "A shell runs everything in the text, so a value with & or ; in it can start any other program. Without a shell, a "
            + "value with a space or a quote in it can still add options.",
        "Start the program itself instead of a shell, and give each value as its own item in ProcessStartInfo.ArgumentList. "
            + "If a value starts with -, the program can still read it as an option, so check it first.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var reader = new BuiltTextReader(context);
        return
            from file in context.CSharpFiles
            from start in FindStarts(file.Root)
            let finding = Judge(start, file, reader)
            where finding is not null
            select finding;
    }

    private Finding? Judge(ProgramStart start, CSharpFile file, BuiltTextReader reader)
    {
        var program = start.Program is null ? "" : reader.Read(start.Program).Text;
        var name = Path.GetFileNameWithoutExtension(program.Trim().Split('/', '\\')[^1]);
        var isShell = Shells.Contains(name);

        // Items are only safe without a shell: ["-c", text] still runs the text.
        var texts = isShell ? start.Texts.Concat(start.Items) : start.Texts;
        var found = texts
            .Where(text => isShell || !IsList(text, reader))
            .Select(text => (Text: text, Values: reader.Read(text).OpenValues))
            .Where(text => text.Values.Count > 0)
            .ToList();
        if (found.Count == 0)
            return null;

        var severity = file.IsTestCode ? Severity.Low : isShell ? Severity.High : Severity.Medium;
        var label = name is "" or "?" ? "another program" : name;
        var place = found[0].Text.PlaceName();
        var values = BuiltText.Describe([.. found.SelectMany(text => text.Values)]);
        return new Finding(
            Info, severity, file.File, CSharpFile.LineOf(found[0].Text), $"{place} {label}",
            isShell
                ? $"{place} puts {values} into a command for {label}, which can run several commands"
                : $"{place} puts {values} into the argument text of {label}");
    }

    /// <summary>
    /// Collects what belongs to one start, because the program and its arguments are often set on different lines.
    /// </summary>
    private static IEnumerable<ProgramStart> FindStarts(SyntaxNode root)
    {
        var starts = new Dictionary<(SyntaxNode? Member, string Name), ProgramStart>();
        foreach (var node in root.DescendantNodes())
        {
            switch (node)
            {
                case BaseObjectCreationExpressionSyntax creation when IsStartInfo(creation):
                    var created = StartOf(creation, NameOf(creation) ?? $"at {creation.SpanStart}");
                    AddArguments(created, creation.ArgumentList);
                    foreach (var setting in creation.Initializer?.Expressions.OfType<AssignmentExpressionSyntax>() ?? [])
                        Set(created, setting.Left.MemberName(), setting.Right);
                    break;

                case InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax method } call
                    when method.Name.Identifier.ValueText == "Start" && method.Expression.MemberName() == "Process"
                        && call.ArgumentList.Arguments.Count > 1:
                    AddArguments(StartOf(call, $"at {call.SpanStart}"), call.ArgumentList);
                    break;

                // process.StartInfo.Arguments = text
                case AssignmentExpressionSyntax { Left: MemberAccessExpressionSyntax { Expression: var target } left } later:
                    if (Known(target) is { } changed)
                        Set(changed, left.MemberName(), later.Right);
                    break;

                // start.ArgumentList.Add(text)
                case InvocationExpressionSyntax
                {
                    Expression: MemberAccessExpressionSyntax
                    {
                        Name.Identifier.ValueText: "Add",
                        Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "ArgumentList" } list
                    }
                } add:
                    Known(list.Expression)?.Items.AddRange(add.ArgumentList.Arguments.Select(a => a.Expression));
                    break;
            }
        }

        return starts.Values;

        ProgramStart StartOf(SyntaxNode node, string name)
        {
            var key = (MemberKey(node), name);
            if (!starts.TryGetValue(key, out var start))
                starts[key] = start = new ProgramStart();
            return start;
        }

        ProgramStart? Known(ExpressionSyntax target) =>
            target.MemberName() == "StartInfo"
                ? StartOf(target, target.ToString())
                : starts.GetValueOrDefault((MemberKey(target), target.ToString()));
    }

    private static SyntaxNode? MemberKey(SyntaxNode node) =>
        CodeScope.MemberOf(node) is GlobalStatementSyntax statement ? statement.Parent : CodeScope.MemberOf(node);

    private static void AddArguments(ProgramStart start, ArgumentListSyntax? arguments)
    {
        if (arguments is null)
            return;
        start.Program = arguments.Arguments.ElementAtOrDefault(0)?.Expression ?? start.Program;
        if (arguments.Arguments.ElementAtOrDefault(1)?.Expression is { } given)
            Set(start, IsListSyntax(given) ? "ArgumentList" : "Arguments", given);
    }

    private static void Set(ProgramStart start, string? property, ExpressionSyntax value)
    {
        switch (property)
        {
            case "FileName":
                start.Program = value;
                break;
            case "Arguments":
                start.Texts.Add(value);
                break;
            case "ArgumentList":
                start.Items.AddRange(value.DescendantNodesAndSelf().Where(node => IsItem(node, value)).Cast<ExpressionSyntax>());
                break;
        }
    }

    /// <summary>Each value in <c>["-c", text]</c>, <c>new[] { "-c", text }</c> or <c>{ "-c", text }</c>.</summary>
    private static bool IsItem(SyntaxNode node, ExpressionSyntax list) => node is ExpressionSyntax && node.Parent switch
    {
        ExpressionElementSyntax element => element.Parent == list,
        SpreadElementSyntax spread => spread.Parent == list,
        InitializerExpressionSyntax initializer => initializer == list || initializer.Parent == list,
        _ => false
    };

    private static bool IsListSyntax(ExpressionSyntax value) =>
        value is CollectionExpressionSyntax or ArrayCreationExpressionSyntax or ImplicitArrayCreationExpressionSyntax;

    /// <summary>True for a single value that is a list, or whose type is not written here and so could be one.</summary>
    private static bool IsList(ExpressionSyntax value, BuiltTextReader reader) =>
        reader.Read(value) is { Text: "?", OpenValues: [var only] } && !reader.IsText(value) && !reader.IsText(only);

    private static bool IsStartInfo(BaseObjectCreationExpressionSyntax creation) => creation switch
    {
        ObjectCreationExpressionSyntax named => named.Type.SimpleName() == "ProcessStartInfo",
        { Parent.Parent.Parent: VariableDeclarationSyntax declaration } => declaration.Type.SimpleName() == "ProcessStartInfo",
        { Parent: AssignmentExpressionSyntax assignment } => assignment.Left.MemberName() == "StartInfo",
        _ => false
    };

    private static string? NameOf(BaseObjectCreationExpressionSyntax creation) => creation.Parent switch
    {
        EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax variable } => variable.Identifier.ValueText,
        AssignmentExpressionSyntax assignment when assignment.Parent is not InitializerExpressionSyntax =>
            assignment.Left.ToString(),
        _ => null
    };

    private sealed class ProgramStart
    {
        public ExpressionSyntax? Program { get; set; }

        /// <summary>One text with all arguments, which the program or the shell takes apart itself.</summary>
        public List<ExpressionSyntax> Texts { get; } = [];

        /// <summary>Arguments that are given one by one.</summary>
        public List<ExpressionSyntax> Items { get; } = [];
    }
}
