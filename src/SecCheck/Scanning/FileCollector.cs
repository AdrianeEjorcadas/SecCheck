namespace SecCheck.Scanning;

/// <param name="EnvFiles">Kept apart from <paramref name="Files"/>, so that no rule can open one by accident.</param>
public sealed record CollectedFiles(
    IReadOnlyList<SourceFile> Files,
    IReadOnlyList<SourceFile> EnvFiles,
    IReadOnlyList<string> LinkedFolders,
    IReadOnlyList<string> UnreadableFolders);

public static class FileCollector
{
    private static readonly HashSet<string> SkippedFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".vs", ".idea", ".angular", "bin", "obj", "node_modules", "dist", "coverage", "TestResults"
    };

    private const string EnvEnding = ".env";

    private static readonly string[] EnvTemplateWords = ["example", "sample", "template"];

    public static CollectedFiles Collect(string root)
    {
        var files = new List<SourceFile>();
        var envFiles = new List<SourceFile>();
        var linked = new List<string>();
        var unreadable = new List<string>();
        var folders = new Stack<string>([root]);

        while (folders.TryPop(out var folder))
        {
            try
            {
                foreach (var path in Directory.EnumerateFiles(folder))
                {
                    var file = new SourceFile(path, Relative(root, path));
                    (IsEnvFile(file.Name) ? envFiles : files).Add(file);
                }

                foreach (var child in new DirectoryInfo(folder).EnumerateDirectories())
                {
                    if (IsSkippedFolder(child.Name))
                        continue;

                    // A link can point outside the project or back to a parent. OneDrive folders have no LinkTarget.
                    if (child.LinkTarget is null)
                        folders.Push(child.FullName);
                    else
                        linked.Add(Relative(root, child.FullName));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                unreadable.Add(Relative(root, folder));
            }
        }

        return new CollectedFiles(Sorted(files), Sorted(envFiles), linked, unreadable);
    }

    public static bool IsSkippedFolder(string name) => SkippedFolders.Contains(name);

    /// <summary>
    /// True for .env, .env.production, prod.env and .envrc, but not for templates such as .env.example and example.env.
    /// </summary>
    public static bool IsEnvFile(string name)
    {
        if (name.Equals(".envrc", StringComparison.OrdinalIgnoreCase))
            return true;

        var hasEnding = name.EndsWith(EnvEnding, StringComparison.OrdinalIgnoreCase);
        if (!hasEnding && !name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase))
            return false;

        var lastWord = (hasEnding ? name[..^EnvEnding.Length] : name).Split('.')[^1];
        return !EnvTemplateWords.Contains(lastWord, StringComparer.OrdinalIgnoreCase);
    }

    private static string Relative(string root, string path) => Path.GetRelativePath(root, path).Replace('\\', '/');

    private static List<SourceFile> Sorted(List<SourceFile> files) =>
        [.. files.OrderBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)];
}
