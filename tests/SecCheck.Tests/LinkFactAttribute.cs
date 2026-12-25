namespace SecCheck.Tests;

/// <summary>A test that needs a link to a file. Windows only allows those in Developer Mode or for an administrator.</summary>
public sealed class LinkFactAttribute : FactAttribute
{
    private static readonly bool CanLink = TryLink();

    public LinkFactAttribute()
    {
        if (!CanLink)
            Skip = "This computer does not allow links to files. On Windows, turn on Developer Mode";
    }

    private static bool TryLink()
    {
        using var folder = new TestFolder();
        try
        {
            folder.With("target.txt", "").WithLink("link.txt", "target.txt");
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }
}
