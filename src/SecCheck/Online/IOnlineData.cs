namespace SecCheck.Online;

/// <summary>Everything that a scan does on the internet.</summary>
public interface IOnlineData
{
    /// <summary>Downloads a public list. There is deliberately no way to send anything with it.</summary>
    /// <exception cref="OnlineDataException">The address could not be read.</exception>
    string Download(string address);

    /// <summary>
    /// Asks npm which packages have known vulnerabilities, because npm has no list to download. This sends the names
    /// and versions in <paramref name="packageLock"/>, so put nothing else in it.
    /// </summary>
    /// <returns>The JSON report of "npm audit".</returns>
    /// <exception cref="OnlineDataException">npm is not installed or did not give a report.</exception>
    string AuditNpm(string packageLock);
}

public sealed class OnlineDataException(string message, Exception? inner = null) : Exception(message, inner);
