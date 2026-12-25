using System.CommandLine;
using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck;

public static class Cli
{
    private const int Failed = 2;

    public static int Run(string[] args, TextWriter output, TextWriter error, bool useColour)
    {
        var path = new Argument<DirectoryInfo>("path") { Description = "The project folder to check" };
        var failOn = new Option<string>("--fail-on")
        {
            Description = "The lowest severity that gives exit code 1",
            DefaultValueFactory = _ => "high"
        };
        failOn.AcceptOnlyFromAmong("critical", "high", "medium", "low", "none");
        var command = new RootCommand("Checks the source code of .NET projects for security problems.") { path, failOn };

        command.SetAction(parsed =>
        {
            var folder = parsed.GetRequiredValue(path);
            if (!folder.Exists)
            {
                error.WriteLine($"The folder does not exist: {folder.FullName}");
                return Failed;
            }

            var result = Scanner.Scan(folder.FullName, RuleSet.All);
            new ConsoleReporter(useColour).Write(result, output);
            return result.ExitCode(ParseThreshold(parsed.GetRequiredValue(failOn)));
        });

        var parseResult = command.Parse(args);
        var exitCode = parseResult.Invoke(new InvocationConfiguration
        {
            Output = output,
            Error = error,
            EnableDefaultExceptionHandler = false // It would return 1. Program.cs returns 2.
        });

        // System.CommandLine returns 1 for wrong arguments, which here means "found problems".
        return parseResult.Errors.Count > 0 ? Failed : exitCode;
    }

    private static Severity? ParseThreshold(string value) =>
        value == "none" ? null : Enum.Parse<Severity>(value, ignoreCase: true);
}
