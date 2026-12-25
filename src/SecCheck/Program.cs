using SecCheck;

try
{
    return Cli.Run(args, Console.Out, Console.Error, useColour: !Console.IsOutputRedirected);
}
catch (Exception e)
{
    Console.Error.WriteLine($"SecCheck stopped unexpectedly: {e.GetType().Name}");
    return 2;
}
