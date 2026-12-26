using System.Globalization;
using System.Text.RegularExpressions;

namespace SecCheck.Reporting;

/// <summary>Keeps the logs of the newest runs. Never in the scanned project, because they could be committed there.</summary>
public static partial class LogFolder
{
    private const int MaxLogs = 10;

    /// <summary>In the folder of the user: AppData\Local on Windows and ~/.local/share on Linux.</summary>
    public static string Default => Path.Combine(
        // Without this option the answer is empty when the folder does not exist yet, as on a new Linux computer.
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify),
        "SecCheck",
        "logs");

    /// <summary>Starts a new log and deletes the oldest ones. Null when that is not possible.</summary>
    public static (string Path, TextWriter Writer)? TryCreate(string folder, TimeProvider? time = null)
    {
        if (!Path.IsPathFullyQualified(folder))
            return null; // The user has no folder. This would end up in the current one, which can be the project.

        try
        {
            Directory.CreateDirectory(folder);
            DeleteOld(folder); // Before there is a new one, so that it can never delete that.
            var file = Create(folder, (time ?? TimeProvider.System).GetLocalNow());
            return (file.Name, new StreamWriter(file) { AutoFlush = true });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static FileStream Create(string folder, DateTimeOffset now)
    {
        var name = $"seccheck-{now.ToString("yyyy-MM-dd-HHmmss", CultureInfo.InvariantCulture)}";
        for (var number = 1; ; number++)
        {
            var path = Path.Combine(folder, number == 1 ? $"{name}.log" : $"{name}-{number}.log");
            try
            {
                return new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            }
            catch (IOException) when (File.Exists(path))
            {
                // Another run started in the same second.
            }
        }
    }

    /// <summary>Goes by the time of the file, because the clock in the name goes back in autumn.</summary>
    private static void DeleteOld(string folder)
    {
        var old = new DirectoryInfo(folder).EnumerateFiles()
            .Where(file => LogName().IsMatch(file.Name))
            .OrderByDescending(file => file.LastWriteTimeUtc)
            .Skip(MaxLogs - 1)
            .ToList();
        foreach (var file in old)
        {
            try
            {
                file.Delete();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Someone has it open. The next run tries again.
            }
        }
    }

    [GeneratedRegex(@"^seccheck-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}(-[0-9]+)?\.log\z")]
    private static partial Regex LogName();
}
