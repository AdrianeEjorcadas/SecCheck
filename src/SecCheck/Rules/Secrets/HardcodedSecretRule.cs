using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class HardcodedSecretRule : IRule
{
    private static readonly HashSet<string> SettingMethods =
        ["UseSetting", "GetValue", "SetEnvironmentVariable", "Add", "TryAdd"];

    /// <summary>Methods whose first text is the name of a setting.</summary>
    private static readonly HashSet<string> ReadingMethods =
    [
        "GetValue", "GetRequiredValue", "GetSection", "GetRequiredSection", "GetConnectionString", "GetEnvironmentVariable",
        "GetSecret"
    ];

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
        foreach (var literal in root.DescendantNodes().OfType<LiteralExpressionSyntax>())
        {
            var value = literal.Token.ValueText;
            if (literal.IsKind(SyntaxKind.StringLiteralExpression)
                && !TokenFormats.IsMatch(value) // SEC002 reports these.
                && Describe(literal) is var (subject, description))
                yield return new FoundSecret(
                    subject, description, CSharpFile.LineOf(literal), SecretValues.PasswordIn(value) ?? value);
        }
    }

    private static (string Subject, string Description)? Describe(LiteralExpressionSyntax literal)
    {
        var value = literal.Token.ValueText;
        if (SecretValues.ContainsPassword(value))
            return ("connection string", "A connection string or address contains a password");
        if (IsSigningKey(literal) && !SecretValues.IsPlaceholder(value))
            return ("signing key", "A signing key is created from a fixed text");
        return SecretValues.LooksLikeSecret(value) && TargetOf(literal) is { } name
            ? (name, $"\"{name}\" has a fixed value")
            : null;
    }

    /// <summary>
    /// True for <c>new SymmetricSecurityKey(Encoding.UTF8.GetBytes("text"))</c>. The text must be converted directly:
    /// in <c>GetBytes(configuration.GetValue("Jwt:Key"))</c> it is only the name of a setting.
    /// </summary>
    private static bool IsSigningKey(LiteralExpressionSyntax literal) =>
        literal.Parent is ArgumentSyntax
        {
            Parent.Parent: InvocationExpressionSyntax
            {
                Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "GetBytes" or "FromBase64String" },
                Parent: ArgumentSyntax { Parent.Parent: ObjectCreationExpressionSyntax creation }
            }
        }
        && creation.Type.ToString().EndsWith("SymmetricSecurityKey", StringComparison.Ordinal);

    /// <summary>The name of the secret that the literal is the value of, or null when it is not one.</summary>
    private static string? TargetOf(LiteralExpressionSyntax literal) => literal.Parent switch
    {
        EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax variable } => Secret(variable.Identifier.ValueText),
        EqualsValueClauseSyntax { Parent: PropertyDeclarationSyntax property } => Secret(property.Identifier.ValueText),
        EqualsValueClauseSyntax { Parent: ParameterSyntax parameter } => Secret(parameter.Identifier.ValueText),
        AssignmentExpressionSyntax assignment when assignment.Right == literal => SecretIn(assignment.Left),

        // configuration["Jwt:Key"] ?? "fallback", and password == "backdoor"
        BinaryExpressionSyntax binary when binary.Kind()
                is SyntaxKind.CoalesceExpression or SyntaxKind.EqualsExpression or SyntaxKind.NotEqualsExpression =>
            SecretIn(binary.Left == literal ? binary.Right : binary.Left),

        // { "Jwt:Key", "value" } in a dictionary. In a list, both texts are values.
        InitializerExpressionSyntax { Expressions: [LiteralExpressionSyntax key, var second] } pair
            when second == literal && pair.IsKind(SyntaxKind.ComplexElementInitializerExpression) => SecretKey(key),

        ArgumentSyntax { Parent: ArgumentListSyntax { Parent: InvocationExpressionSyntax call } list } argument =>
            SecretArgument(call, list.Arguments, argument),
        ArgumentSyntax { NameColon.Name.Identifier.ValueText: var name } => Secret(name),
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
