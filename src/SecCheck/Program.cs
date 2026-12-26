using SecCheck;

try
{
    return Cli.Run(
        args,
        Console.Out,
        Console.Error,
        useColour: !Console.IsOutputRedirected,
        progressWidth: Console.IsErrorRedirected ? null : () => Console.WindowWidth);
}
catch (Exception e)
{
    Console.Error.WriteLine($"SecCheck stopped unexpectedly: {e.GetType().Name}");
    return 2;
}
