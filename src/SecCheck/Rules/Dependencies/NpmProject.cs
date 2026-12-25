using System.Text;
using System.Text.Json;
using SecCheck.Scanning;

namespace SecCheck.Rules.Dependencies;

/// <param name="Range">Such as ^21.2.0.</param>
internal sealed record NpmDependency(string Name, string Range, int Line, bool IsDevelopment);

/// <summary>A package.json with the package-lock.json next to it.</summary>
/// <param name="Lock">Null when there is none that can be used.</param>
internal sealed record NpmProject(SourceFile File, IReadOnlyList<NpmDependency> Dependencies, NpmLock? Lock)
{
    public static IReadOnlyList<NpmProject> FindAll(ScanContext context) =>
    [
        .. from file in context.Files
           where file.Name.Equals("package.json", StringComparison.OrdinalIgnoreCase)
           let dependencies = ReadDependencies(file, context)
           where dependencies is not null
           select new NpmProject(file, dependencies, NpmLock.Load(file, context))
    ];

    /// <summary>Such as "web/", or "" for the scanned folder itself.</summary>
    public string Folder => File.RelativePath[..^File.Name.Length];

    /// <summary>Uses the reader instead of a document, because only the reader knows the position of a value.</summary>
    private static List<NpmDependency>? ReadDependencies(SourceFile file, ScanContext context)
    {
        if (context.ReadText(file) is not { } text)
            return null;

        var dependencies = new List<NpmDependency>();
        var utf8 = Encoding.UTF8.GetBytes(text);
        var reader = new Utf8JsonReader(utf8);
        string section = "", name = "";
        // Counts on from the last value, because counting from the start each time is slow in a large file.
        int line = 1, counted = 0;
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.PropertyName && reader.CurrentDepth == 1)
                    section = reader.TextOrSource();
                else if (reader.TokenType == JsonTokenType.PropertyName && reader.CurrentDepth == 2)
                    name = reader.TextOrSource();
                else if (reader.TokenType == JsonTokenType.String && reader.CurrentDepth == 2
                    && section is "dependencies" or "devDependencies" or "optionalDependencies")
                {
                    var start = (int)reader.TokenStartIndex;
                    line += utf8.AsSpan(counted, start - counted).Count((byte)'\n');
                    counted = start;
                    dependencies.Add(new NpmDependency(name, reader.TextOrSource(), line, section == "devDependencies"));
                }
            }

            return dependencies;
        }
        catch (JsonException e)
        {
            context.AddFailure($"{file.RelativePath} is not valid JSON at line {e.LineNumber + 1}");
            return null;
        }
    }
}
