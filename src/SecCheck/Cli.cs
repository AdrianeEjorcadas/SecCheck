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
    /// <param name="logFolder">Gets a log of the run. Null writes none.</param>
    public static int Run(
        string[] args,
        TextWriter output,
        TextWriter error,
        bool useColour,
        Func<IOnlineData>? connect = null,
        Func<int>? progressWidth = null,
        string? logFolder = null)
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
        var noLog = new Option<bool>("--no-log") { Description = "Do not keep a log of this run in your user folder" };
        var command = new RootCommand("Checks the source code of .NET and Angular projects for security problems.")
        {
            path, failOn, online, noHistory, json, html, sarif, noLog
        };

        command.SetAction(parsed =>
        {
            var folder = parsed.GetRequiredValue(path);
            if (!folder.Exists)
            {
                error.WriteLine($"The folder does not exist: {folder.FullName}");
                return Failed;
            }

            return WithLog(parsed.GetValue(noLog) ? null : logFolder, error, log => Check(parsed, folder, log));
        });

        int Check(ParseResult parsed, DirectoryInfo folder, ScanLog? log)
        {
            log?.Begin(
                folder.Name,
                $"online: {parsed.GetValue(online)}, history: {!parsed.GetValue(noHistory)}, fail on: {parsed.GetValue(failOn)}");

            var source = parsed.GetValue(online) ? connect?.Invoke() ?? new HttpOnlineData() : null;
            var rules = RuleSet.Create(source, withHistory: !parsed.GetValue(noHistory));
            ScanResult result;
            using (var progress = progressWidth is null ? null : new ConsoleProgress(error, progressWidth))
            {
                IScanObserver?[] observers = [progress, log];
                result = Scanner.Scan(folder.FullName, rules, [.. observers.OfType<IScanObserver>()]);
            }

            log?.Step($"Scan finished, findings: {result.Findings.Count}, ignored: {result.Ignored.Count}");
            new ConsoleReporter(useColour).Write(result, output);

            (IReporter Reporter, FileInfo? File)[] reports =
            [
                (new JsonReporter(), parsed.GetValue(json)),
                (new HtmlReporter(DateTimeOffset.Now), parsed.GetValue(html)),
                (new SarifReporter(), parsed.GetValue(sarif))
            ];
            var allWritten = true;
            foreach (var (reporter, file) in reports)
                allWritten &= file is null || TryWrite(reporter, result, file, error, log);

            if (!allWritten)
                return Failed;
            return result.ExitCode(ParseThreshold(parsed.GetRequiredValue(failOn)));
        }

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

    /// <summary>
    /// Nobody asked for the log, so a log that cannot be written gives a warning, but never another exit code.
    /// </summary>
    private static int WithLog(string? logFolder, TextWriter error, Func<ScanLog?, int> run)
    {
        if (logFolder is null)
            return run(null);

        var file = LogFolder.TryCreate(logFolder);
        using var log = file is null ? null : new ScanLog(file.Value.Writer);
        var exitCode = Failed;
        try
        {
            exitCode = run(log);
            log?.Step($"Exit code: {exitCode}");
            return exitCode;
        }
        catch (Exception e)
        {
            log?.Crashed(e);
            throw;
        }
        finally
        {
            if (log is null || log.HasFailed)
                error.WriteLine($"Could not write a log in {logFolder}. This does not change the result.");
            else if (exitCode == Failed)
                error.WriteLine($"The log of this run: {file!.Value.Path}");
        }
    }

    private static bool TryWrite(IReporter reporter, ScanResult result, FileInfo file, TextWriter error, ScanLog? log)
    {
        log?.Step($"Writing the report with {reporter.GetType().Name}");
        try
        {
            using var writer = file.CreateText();
            reporter.Write(result, writer);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            error.WriteLine($"Could not write the report to {file.FullName}");
            log?.Crashed(e);
            return false;
        }
    }

    private static Severity? ParseThreshold(string value) =>
        value == "none" ? null : Enum.Parse<Severity>(value, ignoreCase: true);
}
