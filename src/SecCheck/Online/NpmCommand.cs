using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using SecCheck.Scanning;

namespace SecCheck.Online;

/// <summary>Runs "npm audit" in an empty temporary folder, so it never sees the scanned project or its .npmrc.</summary>
internal static class NpmCommand
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    // --include undoes personal settings that would leave packages out of the report.
    private static readonly string[] Arguments =
    [
        "audit", "--json", "--package-lock-only", "--ignore-scripts", "--registry=https://registry.npmjs.org/",
        "--include=dev", "--include=optional", "--include=peer", "--logs-max=0"
    ];

    private static readonly string[] KnownErrors =
        ["ENOTFOUND", "EAI_AGAIN", "ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH"];

    public static string Audit(string packageLock)
    {
        var npm = InstalledProgram.Find("npm", windowsExtension: ".cmd")
            ?? throw new OnlineDataException("npm is not installed");

        var folder = Directory.CreateTempSubdirectory("seccheck-npm-");
        try
        {
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"), "{}");
            File.WriteAllText(Path.Combine(folder.FullName, "package-lock.json"), packageLock);

            // The exit code is 1 both for vulnerabilities and for errors, so only the output tells them apart.
            var output = Run(npm, folder.FullName);
            return IsReport(output)
                ? output
                : throw new OnlineDataException(
                    $"npm did not give a report{ReasonIn(output)}. \"npm ping\" shows whether it can connect");
        }
        finally
        {
            Delete(folder);
        }
    }

    private static bool IsReport(string output)
    {
        try
        {
            using var json = JsonDocument.Parse(output);
            return json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("vulnerabilities", out _);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Such as " (ECONNREFUSED)", or nothing when the reason is not known here. Never the text of npm itself: it can name a
    /// proxy inside a company, and people share reports.
    /// </summary>
    private static string ReasonIn(string output)
    {
        try
        {
            using var json = JsonDocument.Parse(output);
            if (json.RootElement.ValueKind != JsonValueKind.Object)
                return "";
            if (json.RootElement.TryGetProperty("statusCode", out var status) && status.ValueKind == JsonValueKind.Number)
                return $" (HTTP {status})";
            if (!json.RootElement.TryGetProperty("message", out var message))
                return "";

            var text = message.GetRawText();
            var reason = text.Contains("certificate", StringComparison.Ordinal)
                ? "certificate not trusted" // By npm. Some companies read all traffic with a certificate of their own.
                : KnownErrors.FirstOrDefault(error => text.Contains(error, StringComparison.Ordinal));
            return reason is null ? "" : $" ({reason})";
        }
        catch (JsonException)
        {
            return "";
        }
    }

    private static string Run(string npm, string folder)
    {
        using var process = Start(npm, folder);
        process.ErrorDataReceived += (_, _) => { };
        process.BeginErrorReadLine();
        var output = process.StandardOutput.ReadToEndAsync();

        if (!process.WaitForExit(Timeout))
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit();
            throw new OnlineDataException($"npm did not answer within {Timeout.TotalSeconds} seconds");
        }

        return output.GetAwaiter().GetResult();
    }

    private static Process Start(string npm, string folder)
    {
        var start = new ProcessStartInfo(npm, Arguments)
        {
            WorkingDirectory = folder,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        try
        {
            return Process.Start(start)!;
        }
        catch (Win32Exception e) // The file is there, but cannot be started.
        {
            throw new OnlineDataException("npm could not be started", e);
        }
    }

    private static void Delete(DirectoryInfo folder)
    {
        try
        {
            folder.Delete(recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // It only holds public package names, and the system cleans its temporary folder.
        }
    }
}
