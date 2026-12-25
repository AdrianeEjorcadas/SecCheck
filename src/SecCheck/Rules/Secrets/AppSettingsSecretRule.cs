using System.Text;
using System.Text.Json;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

public sealed class AppSettingsSecretRule : IRule
{
    public RuleInfo Info { get; } = new(
        "SEC001",
        "Secret in appsettings",
        "Everyone who can read the repository can use it, and git keeps it after the line is deleted.",
        "Change the secret at its provider first, because removing the line does not make it safe again. Then keep the "
            + "new one in user secrets for development and in environment variables for production.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        foreach (var file in context.Files.Where(IsAppSettings))
        {
            if (context.ReadText(file) is not { } text)
                continue;

            foreach (var (path, value, line) in ReadStrings(file, text, context))
            {
                if (TokenFormats.IsMatch(value) || Describe(path, value) is not { } description)
                    continue; // SEC002 reports the known token formats.

                var (severity, exposure) = Exposure.Of(file, context);
                yield return new Finding(Info, severity, file, line, path, $"\"{path}\" {description}, and {exposure}");
            }
        }
    }

    private static bool IsAppSettings(SourceFile file) =>
        file.Name.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) && file.HasExtension(".json");

    private static string? Describe(string path, string value)
    {
        if (SecretValues.ContainsPassword(value))
            return "contains a password";
        return SecretNames.IsSecretSetting(path) && !SecretValues.IsPlaceholder(value) && !SecretValues.IsAddress(value)
            ? "has a real value"
            : null;
    }

    /// <summary>Uses the reader instead of a document, because only the reader knows the position of a value.</summary>
    private static List<(string Path, string Value, int Line)> ReadStrings(
        SourceFile file, string text, ScanContext context)
    {
        var found = new List<(string, string, int)>();
        var utf8 = Encoding.UTF8.GetBytes(text);
        var reader = new Utf8JsonReader(utf8, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        });
        var parents = new Stack<string>();
        var name = "";

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject or JsonTokenType.StartArray:
                        parents.Push(name);
                        break;
                    case JsonTokenType.EndObject or JsonTokenType.EndArray:
                        name = parents.Pop();
                        break;
                    case JsonTokenType.PropertyName:
                        name = Join(parents.Peek(), reader.GetString()!);
                        break;
                    case JsonTokenType.String:
                        var line = utf8.AsSpan(0, (int)reader.TokenStartIndex).Count((byte)'\n') + 1;
                        found.Add((name, reader.GetString()!, line));
                        break;
                }
            }
        }
        catch (JsonException e)
        {
            context.AddFailure($"{file.RelativePath} is not valid JSON at line {e.LineNumber + 1}");
        }

        return found;
    }

    private static string Join(string parent, string name) => parent.Length == 0 ? name : $"{parent}:{name}";
}
