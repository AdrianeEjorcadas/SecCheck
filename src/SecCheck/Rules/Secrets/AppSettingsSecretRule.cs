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

            var (secrets, brokenLine) = Find(text);
            if (brokenLine is not null)
                context.AddFailure($"{file.RelativePath} is not valid JSON at line {brokenLine}");

            foreach (var secret in secrets)
            {
                var (severity, exposure) = Exposure.Of(file, context);
                yield return new Finding(
                    Info, severity, file, secret.Line, secret.Subject, $"{secret.Description}, and {exposure}");
            }
        }
    }

    /// <returns>The secrets, and the line where the JSON is wrong. After that line nothing is read.</returns>
    public static (IReadOnlyList<FoundSecret> Secrets, long? BrokenLine) Find(string text)
    {
        var (strings, brokenLine) = ReadStrings(text);
        return ([
            .. from item in strings
               where !TokenFormats.IsMatch(item.Value) // SEC002 reports the known token formats.
               let description = Describe(item.Path, item.Value)
               where description is not null
               select new FoundSecret(
                   item.Path, $"\"{item.Path}\" {description}", item.Line, SecretValues.PasswordIn(item.Value) ?? item.Value)
        ], brokenLine);
    }

    public static bool IsAppSettings(SourceFile file) =>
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
    private static (List<(string Path, string Value, int Line)> Strings, long? BrokenLine) ReadStrings(string text)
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
        // Counts on from the last value, because counting from the start each time is slow in a large file.
        var line = 1;
        var counted = 0;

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
                        name = Join(parents.Peek(), reader.TextOrSource());
                        break;
                    case JsonTokenType.String:
                        var start = (int)reader.TokenStartIndex;
                        line += utf8.AsSpan(counted, start - counted).Count((byte)'\n');
                        counted = start;
                        found.Add((name, reader.TextOrSource(), line));
                        break;
                }
            }
        }
        catch (JsonException e)
        {
            return (found, (e.LineNumber ?? 0) + 1);
        }

        return (found, null);
    }

    private static string Join(string parent, string name) => parent.Length == 0 ? name : $"{parent}:{name}";
}
