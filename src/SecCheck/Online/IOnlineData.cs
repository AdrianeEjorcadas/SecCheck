namespace SecCheck.Online;

/// <summary>
/// Downloads public lists. There is deliberately no way to send anything, so a scan cannot reveal what a project uses.
/// </summary>
public interface IOnlineData
{
    /// <exception cref="OnlineDataException">The address could not be read.</exception>
    string Download(string address);
}

public sealed class OnlineDataException(string address, Exception inner)
    : Exception($"Could not download {address}", inner);
