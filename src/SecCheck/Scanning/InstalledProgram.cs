namespace SecCheck.Scanning;

public static class InstalledProgram
{
    /// <summary>
    /// The full path of a program, or null when it is not installed. With only a name, the current folder is searched
    /// too. That can be the scanned project, and a file from it would then run.
    /// </summary>
    /// <param name="windowsExtension">npm is a .cmd file there.</param>
    public static string? Find(string name, string windowsExtension = ".exe")
    {
        var file = OperatingSystem.IsWindows() ? name + windowsExtension : name;
        return (Environment.GetEnvironmentVariable("PATH") ?? "")
            .Split(Path.PathSeparator)
            .Select(folder => folder.Trim('"'))
            .Where(Path.IsPathFullyQualified) // "." in PATH would be the current folder again.
            .Select(folder => Path.Combine(folder, file))
            .FirstOrDefault(File.Exists);
    }
}
