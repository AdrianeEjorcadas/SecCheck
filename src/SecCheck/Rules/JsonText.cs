using System.Text;
using System.Text.Json;

namespace SecCheck.Rules;

internal static class JsonText
{
    /// <summary>
    /// The text or name at the reader. .NET cannot read half a character, such as <c>"\ud800"</c>. That text stays as it
    /// is written in the file, so that it does not hide the rest.
    /// </summary>
    public static string TextOrSource(this ref Utf8JsonReader reader)
    {
        try
        {
            return reader.GetString()!;
        }
        catch (InvalidOperationException)
        {
            return Encoding.UTF8.GetString(reader.ValueSpan);
        }
    }
}
