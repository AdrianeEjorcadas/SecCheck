using System.Text.RegularExpressions;
using SecCheck.Scanning;

namespace SecCheck.Rules.Secrets;

/// <param name="isEnabled">False with --no-history.</param>
public sealed class HistorySecretRule(bool isEnabled = true) : IRule
{
    private const int MaxNamedFiles = 5;

    public RuleInfo Info { get; } = new(
        "SEC005",
        "Secret in git history",
        "Deleting a secret from a file leaves it in the older commits, and everyone with a copy of the repository can read those.",
        "Change the secret at its provider. After a push, nothing else makes it safe again. Then put this finding in "
            + "seccheck.json, with the change as the reason. Rewriting the history is optional, and breaks every other copy.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        if (!isEnabled)
        {
            context.AddLimit("The git history was not checked for deleted secrets, because of --no-history");
            return [];
        }

        return context.Files.Concat(context.EnvFiles)
            .Select(file => context.Git.FindRepository(Path.GetDirectoryName(file.FullPath)!))
            .Append(context.Git.FindRepository(context.Root))
            .OfType<string>()
            .Distinct()
            .ToList()
            .SelectMany(repository => CheckRepository(repository, context));
    }

    private List<Finding> CheckRepository(string repository, ScanContext context)
    {
        var name = Path.GetFileName(repository);
        if (GitHistory.ListVersions(repository) is not { } versions)
        {
            context.AddFailure($"Git could not read the history of {name}");
            return [];
        }

        if (GitHistory.IsShallow(repository))
            context.AddLimit($"This copy of {name} has only a part of the git history, so older commits were not checked");

        var files = versions
            .Select(version => (Version: version, File: FileOf(repository, version.Path, context)))
            .Where(x => x.File is not null)
            .Select(x => (x.Version, File: x.File!))
            .ToList();
        return [.. CheckEnvFiles(files, context), .. CheckTexts(repository, name, files, context)];
    }

    /// <summary>Goes by the name only. The contents are not read, just like those of a current .env file.</summary>
    private IEnumerable<Finding> CheckEnvFiles(IEnumerable<(FileVersion Version, SourceFile File)> files, ScanContext context) =>
        from version in files
        where FileCollector.IsEnvFile(version.File.Name)
        group version by version.File into sameFile
        where !context.EnvFiles.Contains(sameFile.Key) || context.Git.StatusOf(sameFile.Key) != GitStatus.Tracked // SEC004
        let isPushed = sameFile.Any(x => x.Version.IsPushed)
        select CreateFinding(
            sameFile.Key, sameFile.First().Version, isPushed, isTestCode: false, sameFile.Key.Name,
            "This file was in git, and its contents were not read");

    private List<Finding> CheckTexts(
        string repository, string name, IEnumerable<(FileVersion Version, SourceFile File)> files, ScanContext context)
    {
        var versions = files.Where(x => !FileCollector.IsEnvFile(x.File.Name) && KnownTokenRule.IsText(x.File))
            .Select((x, order) => (x.Version, x.File, Order: order))
            .ToLookup(x => x.Version.Content);
        var contents = versions.Select(group => group.Key).ToList();
        var uses = new List<(FileVersion Version, SourceFile File, int Order, FoundSecret Secret)>();
        var unread = new List<string>();
        var answered = 0;
        foreach (var (content, text) in GitHistory.ReadTexts(repository, contents))
        {
            answered++;
            foreach (var (version, file, order) in versions[content])
            {
                var (secrets, isComplete) = text is null ? ([], false) : Find(file, text);
                uses.AddRange(secrets.Select(secret => (version, file, order, secret)));
                if (!isComplete)
                    unread.Add(file.RelativePath);
            }
        }

        if (answered < contents.Count)
            context.AddFailure($"Git stopped while the history of {name} was read");
        if (unread.Count > 0)
        {
            context.AddLimit(
                $"{unread.Count} old {(unread.Count == 1 ? "version of a file" : "versions of files")} in the git history of "
                    + $"{name} could not be read completely: {NamesOf(unread)}");
        }

        if (uses.Count == 0)
            return [];

        // SEC001, SEC002 and SEC003 report what is still there.
        var current = CurrentValues(context);
        return
        [
            .. from use in uses
               where !current.Contains(use.Secret.Value)
               group use by (use.Secret.Subject, use.Secret.Value) into same
               let first = same.MinBy(use => use.Order)
               orderby first.Order
               select CreateFinding(
                   first.File, first.Version, same.Any(use => use.Version.IsPushed),
                   same.All(use => IsTestCode(use.File, context)), first.Secret.Subject,
                   $"{first.Secret.Description} in an old version of this file")
        ];
    }

    private static string NamesOf(IEnumerable<string> paths)
    {
        var names = paths.Distinct().Order(StringComparer.Ordinal).ToList();
        return string.Join(", ", names.Take(MaxNamedFiles))
            + (names.Count > MaxNamedFiles ? $" and {names.Count - MaxNamedFiles} more" : "");
    }

    private static HashSet<string> CurrentValues(ScanContext context)
    {
        var code = context.CSharpFiles.ToDictionary(parsed => parsed.File);
        var scripts = context.TypeScriptFiles.ToDictionary(parsed => parsed.File);
        return context.Files.Where(KnownTokenRule.IsText)
            .SelectMany(file => context.ReadText(file) is { } text
                ? Find(file, text, code.GetValueOrDefault(file), scripts.GetValueOrDefault(file)).Secrets
                : [])
            .Select(secret => secret.Value)
            .ToHashSet();
    }

    private Finding CreateFinding(
        SourceFile file, FileVersion version, bool isPushed, bool isTestCode, string subject, string description)
    {
        // With the commit in it, an ignored finding does not hide the next secret with the same name.
        var commit = version.Commit[..7];
        return new Finding(
            Info, isTestCode ? Severity.Low : isPushed ? Severity.Critical : Severity.High, file, null, $"{subject} in {commit}",
            $"{description}. Commit {commit} added it on {version.Date}, and it was {(isPushed ? "pushed" : "not pushed yet")}");
    }

    /// <summary>Old and current files both go through here, so that they are always compared by the same checks.</summary>
    /// <param name="code">The file as C#, if the scan has it already. An old version is parsed here.</param>
    /// <param name="script">The same for TypeScript.</param>
    private static (IReadOnlyList<FoundSecret> Secrets, bool IsComplete) Find(
        SourceFile file, string text, CSharpFile? code = null, TypeScriptFile? script = null)
    {
        var secrets = new List<FoundSecret>();
        try
        {
            secrets.AddRange(KnownTokenRule.Find(text));
            if (AppSettingsSecretRule.IsAppSettings(file))
            {
                var (settings, brokenLine) = AppSettingsSecretRule.Find(text);
                return ([.. secrets, .. settings], brokenLine is null);
            }

            if (file.HasExtension(".cs"))
                secrets.AddRange(HardcodedSecretRule.Find((code ?? CSharpFile.Parse(file, null, text)).Root));
            else if (TypeScriptFile.IsTypeScript(file)
                && (script ?? new TypeScriptFile(file, TypeScriptReader.Read(text))) is { IsTestCode: false } own)
                secrets.AddRange(TypeScriptSecrets.Find(own));
            return (secrets, true);
        }
        catch (Exception e) when (e is FormatException or RegexMatchTimeoutException)
        {
            return (secrets, false); // What was found before the error still counts.
        }
    }

    /// <summary>When the project itself is gone too, the name of its folder decides.</summary>
    private static bool IsTestCode(SourceFile file, ScanContext context) =>
        file.HasExtension(".cs")
        && (context.ProjectOf(file)?.IsTest
            ?? file.RelativePath.Split('/')[..^1].Any(folder =>
                folder.EndsWith("Test", StringComparison.OrdinalIgnoreCase) || folder.EndsWith("Tests", StringComparison.OrdinalIgnoreCase)));

    /// <summary>Null for a file outside the scanned folder, or in a folder that is always skipped, such as node_modules.</summary>
    private static SourceFile? FileOf(string repository, string path, ScanContext context)
    {
        // Not Path.Combine: a name from another system, such as "a:b", would lead somewhere else.
        var fullPath = repository.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar
            + path.Replace('/', Path.DirectorySeparatorChar);
        var root = context.Root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!fullPath.StartsWith(root, comparison))
            return null;

        var relative = fullPath[root.Length..].Replace(Path.DirectorySeparatorChar, '/');
        return relative.Split('/')[..^1].Any(FileCollector.IsSkippedFolder) ? null : new SourceFile(fullPath, relative);
    }
}
