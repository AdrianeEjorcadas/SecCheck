using System.ComponentModel;
using System.Diagnostics;

namespace SecCheck.Scanning;

public enum GitStatus
{
    /// <summary>Git could not answer, for example because it is not installed.</summary>
    Unknown,
    NoRepository,
    Tracked,
    Untracked,
    Ignored
}

/// <summary>
/// Answers whether a file is in git. Looks up the repository per file, because a scanned folder can hold several.
/// </summary>
public sealed class GitInfo
{
    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private static readonly string? Program = InstalledProgram.Find("git");

    private readonly Dictionary<string, string?> _repositoryByFolder = new(PathComparer);
    private readonly Dictionary<string, HashSet<string>?> _trackedByRepository = new(PathComparer);
    private readonly Dictionary<string, GitStatus> _statusByFile = new(PathComparer);

    public GitStatus StatusOf(SourceFile file)
    {
        if (!_statusByFile.TryGetValue(file.FullPath, out var status))
            _statusByFile[file.FullPath] = status = FindStatus(file.FullPath);
        return status;
    }

    private GitStatus FindStatus(string path)
    {
        if (FindRepository(Path.GetDirectoryName(path)!) is not { } repository)
            return GitStatus.NoRepository;

        if (!_trackedByRepository.TryGetValue(repository, out var tracked))
            _trackedByRepository[repository] = tracked = ListTracked(repository);
        if (tracked is null)
            return GitStatus.Unknown;

        var relative = Path.GetRelativePath(repository, path).Replace('\\', '/');
        if (tracked.Contains(relative))
            return GitStatus.Tracked;

        return Run(repository, "check-ignore", "-q", "--", relative)?.ExitCode switch
        {
            0 => GitStatus.Ignored,
            1 => GitStatus.Untracked,
            _ => GitStatus.Unknown
        };
    }

    /// <summary>The root of the repository that contains the folder, or null.</summary>
    public string? FindRepository(string folder)
    {
        if (_repositoryByFolder.TryGetValue(folder, out var known))
            return known;

        // .git is a file instead of a folder in worktrees and submodules.
        var dotGit = Path.Combine(folder, ".git");
        var repository = Directory.Exists(dotGit) || File.Exists(dotGit)
            ? folder
            : Path.GetDirectoryName(folder) is { } parent ? FindRepository(parent) : null;
        return _repositoryByFolder[folder] = repository;
    }

    private static HashSet<string>? ListTracked(string repository) =>
        Run(repository, "ls-files", "-z") is { ExitCode: 0 } result
            ? result.Output.Split('\0', StringSplitOptions.RemoveEmptyEntries).ToHashSet(PathComparer)
            : null;

    private static (int ExitCode, string Output)? Run(string repository, params string[] arguments)
    {
        if (Program is null)
            return null;

        var start = new ProcessStartInfo(Program)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        // The scanned repository's own config could otherwise name a program for git to run.
        foreach (var argument in (string[])["-C", repository, "-c", "core.fsmonitor=false", .. arguments])
            start.ArgumentList.Add(argument);

        try
        {
            using var process = Process.Start(start)!;
            process.ErrorDataReceived += (_, _) => { };
            process.BeginErrorReadLine();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return (process.ExitCode, output);
        }
        catch (Win32Exception)
        {
            return null; // The file is there, but cannot be started.
        }
    }
}
