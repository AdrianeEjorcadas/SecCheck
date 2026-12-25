using System.Text.Json;
using System.Text.Json.Serialization;
using SecCheck.Rules;

namespace SecCheck.Scanning;

/// <summary>A finding that somebody accepted, and why.</summary>
public sealed record IgnoredFinding(Finding Finding, string Reason);

/// <summary>
/// Accepted findings, from seccheck.json in the scanned folder. When anything in the file is wrong, none of it is used:
/// a mistake may show too many findings, but must never hide one.
/// </summary>
public sealed class IgnoreFile
{
    public const string FileName = "seccheck.json";

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        AllowTrailingCommas = true,
        ReadCommentHandling = JsonCommentHandling.Skip
    };

    private readonly Dictionary<Key, string> _reasons = [];

    private IgnoreFile()
    {
    }

    public static IgnoreFile Load(ScanContext context)
    {
        var file = context.Files.FirstOrDefault(f => IsNamed(f.RelativePath));
        foreach (var nested in context.Files.Where(f => IsNamed(f.Name) && f != file))
            context.AddLimit($"{nested.RelativePath} was not used, because it is not in the scanned folder itself");

        var ignores = new IgnoreFile();
        if (file is null || context.ReadText(file) is not { } text)
            return ignores;

        var problems = ignores.Read(text);
        if (problems.Count == 0)
            return ignores;

        foreach (var problem in problems)
            context.AddFailure($"{FileName} was not used: {problem}");
        return new IgnoreFile();
    }

    /// <summary>Splits the findings, and notes each entry that matched none of them.</summary>
    public (List<Finding> Reported, List<IgnoredFinding> Ignored) Apply(
        IEnumerable<Finding> findings, ScanContext context)
    {
        var reported = new List<Finding>();
        var ignored = new List<IgnoredFinding>();
        var unused = _reasons.Keys.ToHashSet();

        foreach (var finding in findings)
        {
            var key = new Key(finding.Rule.Id, finding.File.RelativePath, finding.Subject);
            if (_reasons.TryGetValue(key, out var reason))
            {
                ignored.Add(new IgnoredFinding(finding, reason));
                unused.Remove(key);
            }
            else
            {
                reported.Add(finding);
            }
        }

        foreach (var key in unused)
            context.AddLimit($"{FileName}: the entry for {key} matches nothing. Correct it, or remove it if it is fixed");
        return (reported, ignored);
    }

    private List<string> Read(string text)
    {
        Content? content;
        try
        {
            content = JsonSerializer.Deserialize<Content>(text, Options);
        }
        catch (JsonException e)
        {
            return [$"it is not valid at line {e.LineNumber + 1}"];
        }

        if (content?.Ignore is not { } entries)
            return ["it has no \"ignore\" list"];

        var problems = UnknownFields("the file", content.Unknown).ToList();
        for (var i = 0; i < entries.Count; i++)
            problems.AddRange(Add(entries[i], $"entry {i + 1}"));
        return problems;
    }

    private IEnumerable<string> Add(Entry? entry, string position)
    {
        if (entry is null)
            return [$"{position} is empty"];

        (string Name, string? Value)[] fields =
            [("rule", entry.Rule), ("file", entry.File), ("subject", entry.Subject), ("reason", entry.Reason)];
        List<string> problems =
        [
            .. fields.Where(f => string.IsNullOrWhiteSpace(f.Value)).Select(f => $"{position} has no {f.Name}"),
            .. UnknownFields(position, entry.Unknown)
        ];
        if (problems.Count > 0)
            return problems;

        var key = new Key(entry.Rule!, entry.File!.Replace('\\', '/'), entry.Subject!);
        return _reasons.TryAdd(key, entry.Reason!) ? [] : [$"{position} repeats an earlier one"];
    }

    private static IEnumerable<string> UnknownFields(string position, Dictionary<string, JsonElement>? unknown) =>
        (unknown ?? []).Keys.Select(name => $"{position} has an unknown field \"{name}\"");

    private static bool IsNamed(string path) => path.Equals(FileName, StringComparison.OrdinalIgnoreCase);

    private sealed record Key(string Rule, string File, string Subject)
    {
        public override string ToString() => $"{Rule}, {File}, {Subject}";
    }

    private sealed class Content
    {
        public List<Entry?>? Ignore { get; init; }

        [JsonExtensionData]
        public Dictionary<string, JsonElement>? Unknown { get; init; }
    }

    private sealed class Entry
    {
        public string? Rule { get; init; }

        public string? File { get; init; }

        public string? Subject { get; init; }

        public string? Reason { get; init; }

        [JsonExtensionData]
        public Dictionary<string, JsonElement>? Unknown { get; init; }
    }
}
