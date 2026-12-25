namespace SecCheck.Scanning;

/// <param name="RelativePath">Relative to the scanned folder, always with forward slashes.</param>
public sealed record SourceFile(string FullPath, string RelativePath)
{
    public string Name => Path.GetFileName(FullPath);

    public bool HasExtension(string extension) => Name.EndsWith(extension, StringComparison.OrdinalIgnoreCase);
}
