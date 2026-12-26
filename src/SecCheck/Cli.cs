using System.CommandLine;
using SecCheck.Online;
using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck;

public static class Cli
{
    private const int Failed = 2;

    /// <param name="connect">Only called with --online. Tests replace it.</param>
    /// <param name="progressWidth">The width of the terminal behind <paramref name="error"/>. Null shows no progress.</param>
    public static int Run(
        string[] args,
        TextWriter output,
        TextWriter error,
        bool useColour,
        Func<IOnlineData>? connect = null,
        Func<int>? progressWidth = null)
    {
        var path = new Argument<DirectoryInfo>("path") { Description = "The project folder to check" };
        var failOn = new Option<string>("--fail-on")
        {
            Description = "The lowest severity that gives exit code 1",
            DefaultValueFactory = _ => "high"
        };
        failOn.AcceptOnlyFromAmong("critical", "high", "medium", "low", "none");
        var online = new Option<bool>("--online")
        {
            Description = "Also check packages, .NET and Angular versions. Sends the names and versions of npm packages to npmjs.org"
        };
        var noHistory = new Option<bool>("--no-history") { Description = "Do not look for deleted secrets in the git history" };
        var json = new Option<FileInfo?>("--json") { Description = "Also write the report to this JSON file" };
        var html = new Option<FileInfo?>("--html") { Description = "Also write the report to this HTML file" };
        var sarif = new Option<FileInfo?>("--sarif")
        {
            Description = "Also write the report to this SARIF file, for GitHub code scanning"
        };
        var command = new RootCommand("Checks the source code of .NET and Angular projects for security problems.")
        {
            path, failOn, online, noHistory, json, html, sarif
        };

        command.SetAction(parsed =>
        {
            var folder = parsed.GetRequiredValue(path);
            if (!folder.Exists)
            {
                error.WriteLine($"The folder does not exist: {folder.FullName}");
                return Failed;
            }

            var source = parsed.GetValue(online) ? connect?.Invoke() ?? new HttpOnlineData() : null;
            var rules = RuleSet.Create(source, withHistory: !parsed.GetValue(noHistory));
            ScanResult result;
            using (var progress = progressWidth is null ? null : new ConsoleProgress(error, progressWidth))
                result = Scanner.Scan(folder.FullName, rules, progress is null ? [] : [progress]);

            new ConsoleReporter(useColour).Write(result, output);

            (IReporter Reporter, FileInfo? File)[] reports =
            [
                (new JsonReporter(), parsed.GetValue(json)),
                (new HtmlReporter(DateTimeOffset.Now), parsed.GetValue(html)),
                (new SarifReporter(), parsed.GetValue(sarif))
            ];
            var allWritten = true;
            foreach (var (reporter, file) in reports)
                allWritten &= file is null || TryWrite(reporter, result, file, error);

            if (!allWritten)
                return Failed;
            return result.ExitCode(ParseThreshold(parsed.GetRequiredValue(failOn)));
        });

        // The parser drops a first argument that looks like the program itself, which a folder called "SecCheck" does.
        // With the real name in front, it drops that instead.
        var parseResult = command.Parse([RootCommand.ExecutableName, .. args]);
        var exitCode = parseResult.Invoke(new InvocationConfiguration
        {
            Output = output,
            Error = error,
            EnableDefaultExceptionHandler = false // It would return 1. Program.cs returns 2.
        });

        // System.CommandLine returns 1 for wrong arguments, which here means "found problems".
        return parseResult.Errors.Count > 0 ? Failed : exitCode;
    }

    private static bool TryWrite(IReporter reporter, ScanResult result, FileInfo file, TextWriter error)
    {
        try
        {
            using var writer = file.CreateText();
            reporter.Write(result, writer);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            error.WriteLine($"Could not write the report to {file.FullName}");
            return false;
        }
    }

    private static Severity? ParseThreshold(string value) =>
        value == "none" ? null : Enum.Parse<Severity>(value, ignoreCase: true);
}
