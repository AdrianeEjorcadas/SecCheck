using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class HardcodedSecretRule : IRule
{
    /// <summary>Stands for a value in an interpolated string that is only known when the app runs.</summary>
    private const char Unknown = '\0';

    private static readonly HashSet<string> SettingMethods =
        ["UseSetting", "GetValue", "SetEnvironmentVariable", "Add", "TryAdd"];

    /// <summary>Methods whose first text is the name of a setting.</summary>
    private static readonly HashSet<string> ReadingMethods =
    [
        "GetValue", "GetRequiredValue", "GetSection", "GetRequiredSection", "GetConnectionString", "GetEnvironmentVariable",
        "GetSecret"
    ];

    /// <summary>Classes that get a secret, with its place in the constructor.</summary>
    private static readonly Dictionary<string, (int Index, string What)> Credentials = new()
    {
        ["NetworkCredential"] = (1, "password"), ["ClientSecretCredential"] = (2, "secret"),
        ["BasicAWSCredentials"] = (1, "secret key"), ["StorageSharedKeyCredential"] = (1, "key"),
        ["AzureKeyCredential"] = (0, "key"), ["ApiKeyCredential"] = (0, "key")
    };

    public RuleInfo Info { get; } = new(
        "SEC003",
        "Secret written in code",
        "It is the same in every environment, everyone with the code or the published app can read it, and changing it "
            + "needs a new release.",
        "Read it from configuration, and stop at startup when it is missing. A fallback value is also a hardcoded "
            + "secret. An Angular app cannot keep a secret, so there the API must do the call that needs it. If it was ever used "
            + "for real, change it.");

    public IEnumerable<Finding> Check(ScanContext context) => CheckCSharp(context).Concat(CheckTypeScript(context));

    /// <summary>
    /// Test code is skipped: it never reaches a browser, and login tests are full of made-up passwords.
    /// </summary>
    private IEnumerable<Finding> CheckTypeScript(ScanContext context) =>
        from file in context.TypeScriptFiles
        where !file.IsTestCode
        from secret in TypeScriptSecrets.Find(file)
        let exposure = Exposure.Of(file.File, context)
        let isInBrowser = IsInAngularApp(file.File, context)
        select new Finding(
            Info, isInBrowser && exposure.Severity < Severity.High ? Severity.High : exposure.Severity, file.File, secret.Line,
            secret.Subject,
            $"{secret.Description}, and {Reason(isInBrowser, exposure)}");

    private static string Reason(bool isInBrowser, (Severity Severity, string Description) exposure) => isInBrowser switch
    {
        true when exposure.Severity == Severity.Critical => $"{exposure.Description}, and every visitor of the app can read it",
        true => "every visitor of the app can read it",
        false => exposure.Description
    };

    private static bool IsInAngularApp(SourceFile file, ScanContext context) =>
        context.Files.Where(other => other.Name.Equals("angular.json", StringComparison.OrdinalIgnoreCase))
            .Select(config => config.RelativePath[..^config.Name.Length])
            .Any(folder => file.RelativePath.StartsWith(folder + "src/", StringComparison.OrdinalIgnoreCase)
                || file.RelativePath.StartsWith(folder + "projects/", StringComparison.OrdinalIgnoreCase));

    private IEnumerable<Finding> CheckCSharp(ScanContext context)
    {
        foreach (var file in context.CSharpFiles)
        {
            foreach (var secret in Find(file.Root))
            {
                var (severity, exposure) = file.IsTestCode
                    ? (Severity.Low, "this is test code, so check that it is not used anywhere else")
                    : Exposure.Of(file.File, context);
                yield return new Finding(
                    Info, severity, file.File, secret.Line, secret.Subject, $"{secret.Description}, and {exposure}");
            }
        }
    }

    public static IEnumerable<FoundSecret> Find(CompilationUnitSyntax root)
    {
        foreach (var expression in root.DescendantNodes().OfType<ExpressionSyntax>())
        {
            if (TextOf(expression) is { } value
                && Describe(expression, value) is var (subject, description)
                && !TokenFormats.IsMatch(value)) // SEC002 reports these.
                yield return new FoundSecret(
                    subject, description, CSharpFile.LineOf(expression), SecretValues.PasswordIn(value) ?? value);
        }
    }

    /// <summary>The text of <c>"text"</c>, <c>"text"u8</c> and <c>$"text"</c>, or null for something else.</summary>
    private static string? TextOf(ExpressionSyntax expression) => expression switch
    {
        LiteralExpressionSyntax literal when literal.Kind()
            is SyntaxKind.StringLiteralExpression or SyntaxKind.Utf8StringLiteralExpression => literal.Token.ValueText,
        InterpolatedStringExpressionSyntax text => string.Concat(text.Contents.Select(part =>
            part is InterpolatedStringTextSyntax fixedPart ? fixedPart.TextToken.ValueText : Unknown.ToString())),
        _ => null
    };

    private static (string Subject, string Description)? Describe(ExpressionSyntax text, string value)
    {
        if (SecretValues.PasswordIn(value) is { } password && !password.Contains(Unknown))
            return ("connection string", "A connection string or address contains a password");
        if (value.Contains(Unknown) || SecretValues.IsPlaceholder(value))
            return null;

        var result = WithConversions(text);
        if (IsSigningKey(result))
            return ("signing key", "A signing key is created from a fixed text");
        return SecretValues.LooksLikeSecret(value) && TargetOf(result) is { } name
            ? (name, $"\"{name}\" has a fixed value")
            : null;
    }

    /// <summary>
    /// The whole expression that only passes the text on, such as <c>Encoding.UTF8.GetBytes("text")</c>. Not
    /// <c>GetValue("Jwt:Key")</c>: there the text is the name of a setting.
    /// </summary>
    private static ExpressionSyntax WithConversions(ExpressionSyntax text)
    {
        while (true)
        {
            ExpressionSyntax? around = text.Parent switch
            {
                ParenthesizedExpressionSyntax parentheses => parentheses,
                ConditionalExpressionSyntax choice when choice.Condition != text => choice,
                ArgumentSyntax { Parent.Parent: InvocationExpressionSyntax call }
                    when call.Expression is MemberAccessExpressionSyntax
                        { Name.Identifier.ValueText: "GetBytes" or "FromBase64String" } => call,
                MemberAccessExpressionSyntax
                    { Name.Identifier.ValueText: "ToArray" or "ToCharArray", Parent: InvocationExpressionSyntax call } => call,
                _ => null
            };
            if (around is null)
                return text;
            text = around;
        }
    }

    /// <summary>True for the argument of <c>new SymmetricSecurityKey(...)</c>.</summary>
    private static bool IsSigningKey(ExpressionSyntax value) =>
        value.Parent is ArgumentSyntax { Parent.Parent: ObjectCreationExpressionSyntax creation }
        && creation.Type.SimpleName().EndsWith("SymmetricSecurityKey", StringComparison.Ordinal);

    /// <summary>The name of the secret that this is the value of, or null when it is not one.</summary>
    private static string? TargetOf(ExpressionSyntax value) => value.Parent switch
    {
        EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax variable } => Secret(variable.Identifier.ValueText),
        EqualsValueClauseSyntax { Parent: PropertyDeclarationSyntax property } => Secret(property.Identifier.ValueText),
        EqualsValueClauseSyntax { Parent: ParameterSyntax parameter } => Secret(parameter.Identifier.ValueText),
        AssignmentExpressionSyntax assignment when assignment.Right == value => SecretIn(assignment.Left),

        // configuration["Jwt:Key"] ?? "fallback", and password == "backdoor"
        BinaryExpressionSyntax binary when binary.Kind()
                is SyntaxKind.CoalesceExpression or SyntaxKind.EqualsExpression or SyntaxKind.NotEqualsExpression =>
            SecretIn(binary.Left == value ? binary.Right : binary.Left),

        // { "Jwt:Key", "value" } in a dictionary. In a list, both texts are values.
        InitializerExpressionSyntax { Expressions: [LiteralExpressionSyntax key, var second] } pair
            when second == value && pair.IsKind(SyntaxKind.ComplexElementInitializerExpression) => SecretKey(key),

        ArgumentSyntax { Parent: ArgumentListSyntax { Parent: InvocationExpressionSyntax call } list } argument =>
            SecretArgument(call, list.Arguments, argument),
        ArgumentSyntax { NameColon.Name.Identifier.ValueText: var name } => Secret(name),
        ArgumentSyntax { Parent: ArgumentListSyntax { Parent: ObjectCreationExpressionSyntax creation } list } argument
            when Credentials.TryGetValue(creation.Type.SimpleName(), out var secret)
                && list.Arguments.IndexOf(argument) == secret.Index => $"{creation.Type.SimpleName()} {secret.What}",

        ArrowExpressionClauseSyntax or ReturnStatementSyntax => SecretFrom(value.Parent),
        _ => null
    };

    /// <summary>
    /// The property or method that gives this back, such as <c>DbPassword</c> or <c>GetPasswordAsync</c>. A lambda in it
    /// gives its value to something else.
    /// </summary>
    private static string? SecretFrom(SyntaxNode result) =>
        result.Ancestors().FirstOrDefault(node =>
            node is MemberDeclarationSyntax or LocalFunctionStatementSyntax or AnonymousFunctionExpressionSyntax) switch
        {
            PropertyDeclarationSyntax property => Secret(property.Identifier.ValueText),
            MethodDeclarationSyntax method => Secret(SyntaxHelpers.WithoutSuffix(method.Identifier.ValueText, "Async")),
            LocalFunctionStatementSyntax method => Secret(SyntaxHelpers.WithoutSuffix(method.Identifier.ValueText, "Async")),
            _ => null
        };

    private static string? SecretArgument(
        InvocationExpressionSyntax call, SeparatedSyntaxList<ArgumentSyntax> arguments, ArgumentSyntax argument)
    {
        if (argument.NameColon is { } named)
            return Secret(named.Name.Identifier.ValueText);
        if (arguments.IndexOf(argument) != 1)
            return null;

        // UserManager.CreateAsync(user, "password")
        var method = (call.Expression as MemberAccessExpressionSyntax)?.Name.Identifier.ValueText;
        if (method is "CreateAsync" or "AddPasswordAsync")
            return $"{method} password";

        // UseSetting("Jwt:Key", "value") and GetValue("Jwt:Key", "fallback"). Only known methods, because the first
        // text is shown in the report, and in Login("...", "...") it could be a secret itself.
        return method is not null && SettingMethods.Contains(method) ? SecretKey(arguments[0].Expression) : null;
    }

    private static string? SecretIn(ExpressionSyntax expression) => expression switch
    {
        IdentifierNameSyntax identifier => Secret(identifier.Identifier.ValueText),
        MemberAccessExpressionSyntax member => Secret(member.Name.Identifier.ValueText),
        ElementAccessExpressionSyntax { ArgumentList.Arguments: [var key] } => SecretKey(key.Expression),
        ImplicitElementAccessSyntax { ArgumentList.Arguments: [var key] } => SecretKey(key.Expression),
        InvocationExpressionSyntax { ArgumentList.Arguments: [var first, ..] } call => SecretIn(call, first.Expression),
        _ => null
    };

    /// <summary>
    /// For the place of a key, such as <c>configuration["Jwt:Key"]</c>. Only there is a text a name that can be shown.
    /// Anywhere else it could be a secret itself.
    /// </summary>
    private static string? SecretKey(ExpressionSyntax key) =>
        key is LiteralExpressionSyntax { Token.Value: string setting } ? SecretSetting(setting) : SecretIn(key);

    /// <summary>
    /// The name of the setting that a call reads. For another method, such as <c>Hash("text")</c>, only the method is named.
    /// </summary>
    private static string? SecretIn(InvocationExpressionSyntax call, ExpressionSyntax first)
    {
        var name = SecretKey(first);
        return name is null || first is not LiteralExpressionSyntax || ReadingMethods.Contains(call.MethodName() ?? "")
            ? name
            : $"{call.MethodName() ?? "call"}(...)";
    }

    private static string? Secret(string name) => SecretNames.IsSecret(name) ? name : null;

    private static string? SecretSetting(string path) => SecretNames.IsSecretSetting(path) ? path : null;
}
