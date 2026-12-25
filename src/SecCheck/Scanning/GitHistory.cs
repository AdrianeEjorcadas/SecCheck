using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace SecCheck.Scanning;

/// <param name="Path">Relative to the repository, with forward slashes.</param>
/// <param name="Content">The id that git gives to the contents. Files with the same contents share it.</param>
/// <param name="Commit">The oldest commit that has this version.</param>
/// <param name="IsPushed">True when a commit with this version is on a remote, as far as this computer knows.</param>
public sealed record FileVersion(string Path, string Content, string Commit, string Date, bool IsPushed);

/// <summary>Reads old versions of files from git: all branches and tags, and the latest stash.</summary>
public static class GitHistory
{
    private const int MaxFileSize = 5 * 1024 * 1024;

    /// <summary>Every version of every file, oldest first. Null when git cannot answer.</summary>
    public static IReadOnlyList<FileVersion>? ListVersions(string repository)
    {
        // -m also shows what a merge itself changed. The settings say what git shows by default, but a user can change that.
        if (GitCommand.Run(
                repository, "-c", "log.showRoot=true", "-c", "log.diffMerges=separate", "log", "--all", "--reverse", "--topo-order",
                "-m", "--raw", "--no-abbrev", "--no-renames", "-z", "--format=%x01%H %cs") is not { ExitCode: 0 } log
            || GitCommand.Run(repository, "rev-list", "--remotes") is not { ExitCode: 0 } remote)
            return null;

        var pushed = remote.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
        var positions = new Dictionary<(string, string), int>();
        var versions = new List<FileVersion>();
        var commit = "";
        var date = "";

        var parts = log.Output.Split('\0');
        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i].TrimStart('\n');
            if (part.StartsWith('\x01'))
            {
                commit = part[1..^11];
                date = part[^10..];
            }
            else if (part.StartsWith(':'))
            {
                // ":old mode, new mode, old content, new content, kind of change", and the path as the next part
                var fields = part.Split(' ');
                var path = parts[++i];
                if (fields[1] is "000000" or "160000") // Deleted, or another repository inside this one.
                    continue;

                var isPushed = pushed.Contains(commit);
                if (positions.TryAdd((path, fields[3]), versions.Count))
                    versions.Add(new FileVersion(path, fields[3], commit, date, isPushed));
                else if (isPushed)
                    versions[positions[(path, fields[3])]] = versions[positions[(path, fields[3])]] with { IsPushed = true };
            }
        }

        return versions;
    }

    /// <summary>True when the clone has only the newest commits, as on many build servers.</summary>
    public static bool IsShallow(string repository) =>
        GitCommand.Run(repository, "rev-parse", "--is-shallow-repository") is { ExitCode: 0 } answer
        && answer.Output.Trim() == "true";

    /// <summary>
    /// Reads the contents in memory, one by one. The text is null when it is too large, or missing in a partial clone.
    /// </summary>
    public static IEnumerable<(string Content, string? Text)> ReadTexts(string repository, IReadOnlyCollection<string> contents)
    {
        using var process = GitCommand.Start(repository, "cat-file", "--batch", "--buffer");
        if (process is null)
            yield break;

        try
        {
            // Asking and reading at the same time, because git waits when its output is not read.
            var asking = Task.Run(() => Ask(process, contents));
            using var output = new BufferedStream(process.StandardOutput.BaseStream, 64 * 1024);
            foreach (var content in contents)
            {
                // "<id> blob <size>", or "<id> missing"
                if (ReadLine(output) is not { } header)
                    yield break;
                var fields = header.Split(' ');
                yield return (content, fields.Length == 3 ? ReadText(output, long.Parse(fields[2], CultureInfo.InvariantCulture)) : null);
            }

            asking.Wait();
        }
        finally
        {
            if (!process.HasExited)
                process.Kill();
        }
    }

    private static void Ask(Process process, IEnumerable<string> contents)
    {
        try
        {
            foreach (var content in contents)
                process.StandardInput.Write(content + "\n");
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // Git stopped. The reader then finds the end of the output.
        }
    }

    private static string? ReadLine(Stream stream)
    {
        var line = new StringBuilder();
        while (stream.ReadByte() is var next and >= 0)
        {
            if (next == '\n')
                return line.ToString();
            line.Append((char)next);
        }

        return null;
    }

    private static string? ReadText(Stream stream, long size)
    {
        string? text = null;
        if (size <= MaxFileSize)
        {
            var bytes = new byte[size];
            stream.ReadExactly(bytes);
            using var reader = new StreamReader(new MemoryStream(bytes)); // Knows UTF-8 and UTF-16, like File.ReadAllText.
            text = reader.ReadToEnd();
        }
        else
        {
            var rest = new byte[64 * 1024];
            for (var left = size; left > 0;)
            {
                var count = stream.Read(rest, 0, (int)Math.Min(left, rest.Length));
                if (count == 0)
                    return null;
                left -= count;
            }
        }

        stream.ReadByte(); // The line end after the contents.
        return text;
    }
}
