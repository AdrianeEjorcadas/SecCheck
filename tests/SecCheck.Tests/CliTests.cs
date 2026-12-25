namespace SecCheck.Tests;

public sealed class CliTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);
    private readonly StringWriter _output = new();
    private readonly StringWriter _error = new();

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void A_clean_project_gives_0_and_says_what_was_not_checked()
    {
        Assert.Equal(0, Run(_folder.Root));
        Assert.Contains("does not prove", _output.ToString());
        Assert.Contains("Git history", _output.ToString());
    }

    [Fact]
    public void A_missing_folder_gives_2() => Assert.Equal(2, Run(Path.Combine(_folder.Root, "nope")));

    [Theory]
    [InlineData]
    [InlineData("--unknown")]
    [InlineData(".", "--fail-on", "sometimes")]
    public void Wrong_arguments_give_2(params string[] args) => Assert.Equal(2, Run(args));

    private int Run(params string[] args) => Cli.Run(args, _output, _error, useColour: false);
}
