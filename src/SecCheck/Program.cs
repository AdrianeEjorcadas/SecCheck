using SecCheck;
using SecCheck.Reporting;

try
{
    return Cli.Run(
        args,
        Console.Out,
        Console.Error,
        useColour: !Console.IsOutputRedirected,
        progressWidth: Console.IsErrorRedirected ? null : () => Console.WindowWidth,
        logFolder: LogFolder.Default);
}
catch (Exception e)
{
    Console.Error.WriteLine($"SecCheck stopped unexpectedly: {e.GetType().Name}");
    return 2;
}
