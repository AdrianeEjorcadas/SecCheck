using System.Net;

namespace SecCheck.Online;

public sealed class HttpOnlineData : IOnlineData
{
    private static readonly HttpClient Client = new(new HttpClientHandler
    {
        AutomaticDecompression = DecompressionMethods.All
    })
    {
        Timeout = TimeSpan.FromSeconds(30),
        MaxResponseContentBufferSize = 50 * 1024 * 1024
    };

    public string Download(string address)
    {
        try
        {
            return Client.GetStringAsync(address).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException) // The second is a timeout.
        {
            throw new OnlineDataException($"Could not download {address}", e);
        }
    }

    public string AuditNpm(string packageLock) => NpmCommand.Audit(packageLock);
}
