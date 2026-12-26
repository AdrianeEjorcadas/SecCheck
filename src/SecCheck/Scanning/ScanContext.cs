namespace SecCheck.Scanning;

/// <param name="IsFailure">
/// True when something went wrong, so the scan is incomplete. False for a known limit of what a rule can see.
/// </param>
public sealed record Gap(string Message, bool IsFailure);

/// <summary>Everything a rule may look at. Files are read and parsed once, however many rules use them.</summary>
public sealed class ScanContext
{
    private const long MaxFileSize = 5 * 1024 * 1024;

    private readonly Dictionary<SourceFile, string?> _texts = [];
    private readonly HashSet<Gap> _gaps = [];
    private readonly IReadOnlyList<IScanObserver> _observers;

    public ScanContext(string root, params IReadOnlyList<IScanObserver> observers)
    {
        _observers = observers;
        Root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));

        var collected = FileCollector.Collect(Root);
        Files = collected.Files;
        EnvFiles = collected.EnvFiles;
        Tell(observer => observer.FoundFiles(Files.Count, EnvFiles.Count));
        foreach (var folder in collected.LinkedFolders)
            AddLimit($"The folder {folder} is a link to another folder and was skipped");
        foreach (var folder in collected.UnreadableFolders)
            AddFailure($"Could not open the folder {folder}");

        SourceFile[] projects = [.. Files.Where(f => f.HasExtension(".csproj"))];
        SourceFile[] csharp = [.. Files.Where(f => f.HasExtension(".cs"))];
        SourceFile[] typeScript = [.. Files.Where(TypeScriptFile.IsTypeScript)];
        var total = projects.Length + csharp.Length + typeScript.Length;
        var number = 0;

        Projects = ReadAll(projects, ReadProject);
        CSharpFiles = ReadAll(csharp, ParseCSharp); // Needs the projects.
        TypeScriptFiles = ReadAll(typeScript, ParseTypeScript);

        List<T> ReadAll<T>(SourceFile[] files, Func<SourceFile, T?> read) where T : class
        {
            var all = new List<T>();
            foreach (var file in files)
            {
                number++;
                Tell(observer => observer.Reading(file, number, total));
                if (read(file) is { } result)
                    all.Add(result);
            }

            return all;
        }
    }

    public string Root { get; }

    public IReadOnlyList<SourceFile> Files { get; }

    /// <summary>Only for asking git about them. Their contents are never read.</summary>
    public IReadOnlyList<SourceFile> EnvFiles { get; }

    public IReadOnlyList<DotNetProject> Projects { get; }

    public IReadOnlyList<CSharpFile> CSharpFiles { get; }

    public IReadOnlyList<TypeScriptFile> TypeScriptFiles { get; }

    public GitInfo Git { get; } = new();

    public IReadOnlyCollection<Gap> Gaps => _gaps;

    /// <summary>Records something that a rule cannot see by design.</summary>
    public void AddLimit(string message) => Add(new Gap(message, IsFailure: false));

    /// <summary>Records something that went wrong. The scan then counts as incomplete.</summary>
    public void AddFailure(string message) => Add(new Gap(message, IsFailure: true));

    internal void Tell(Action<IScanObserver> step)
    {
        foreach (var observer in _observers)
            step(observer);
    }

    private void Add(Gap gap)
    {
        if (_gaps.Add(gap))
            Tell(observer => observer.Noted(gap));
    }

    /// <summary>Null when the file cannot be read, which is then recorded as a gap.</summary>
    public string? ReadText(SourceFile file)
    {
        if (!_texts.TryGetValue(file, out var text))
            _texts[file] = text = Load(file);
        return text;
    }

    private string? Load(SourceFile file)
    {
        if (FileCollector.IsEnvFile(file.Name))
            throw new InvalidOperationException("Rules must not read .env files.");

        try
        {
            var info = new FileInfo(file.FullPath);

            // The name and the size are those of the link. Behind it can be a .env file, or a file outside the project.
            // LinkTarget opens the file, so the attributes are asked first. OneDrive files have only the attribute.
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) && info.LinkTarget is not null)
            {
                AddLimit($"{file.RelativePath} is a link to another file and was skipped");
                return null;
            }

            if (info.Length > MaxFileSize)
            {
                AddLimit($"{file.RelativePath} is larger than 5 MB and was skipped");
                return null;
            }

            return File.ReadAllText(file.FullPath);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            AddFailure($"Could not read {file.RelativePath}");
            return null;
        }
    }

    private DotNetProject? ReadProject(SourceFile file)
    {
        if (ReadText(file) is not { } text)
            return null;

        var project = DotNetProject.TryParse(file, text);
        if (project is null)
            AddFailure($"{file.RelativePath} is not valid XML");
        return project;
    }

    private CSharpFile? ParseCSharp(SourceFile file)
    {
        if (ReadText(file) is not { } text)
            return null;

        try
        {
            var parsed = CSharpFile.Parse(file, ProjectOf(file), text);
            if (parsed.FirstLineLeftOut() is { } line)
                AddLimit($"{file.RelativePath}: code that #if leaves out was not checked, starting at line {line}");
            return parsed;
        }
        catch (FormatException e)
        {
            AddFailure($"Could not read {file.RelativePath} as C#. {e.Message}");
            return null;
        }
    }

    private TypeScriptFile? ParseTypeScript(SourceFile file)
    {
        if (ReadText(file) is not { } text)
            return null;

        try
        {
            return new TypeScriptFile(file, TypeScriptReader.Read(text));
        }
        catch (FormatException e)
        {
            AddFailure($"Could not read {file.RelativePath} as TypeScript. {e.Message}");
            return null;
        }
    }

    public DotNetProject? ProjectOf(SourceFile file) =>
        Projects.Where(p => p.Contains(file)).MaxBy(p => p.Folder.Length); // The innermost, if projects are nested.
}
