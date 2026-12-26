using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Reporting;

public sealed class ConsoleProgressTests
{
    private static readonly RuleInfo Rule = new("INJ001", "SQL built from values", "Why", "Fix");

    private readonly StringWriter _output = new();
    private readonly ManualTime _time = new();
    private int _width = 80;

    [Fact]
    public void A_quick_scan_shows_nothing()
    {
        using (var progress = Start())
        {
            progress.Reading(File("App/A.cs"), 1, 1);
            _time.Move(0.2);
        }

        Assert.Equal("", _output.ToString());
    }

    [Fact]
    public void The_line_shows_the_current_step()
    {
        using var progress = Start();

        _time.Move(0.3);
        Assert.Equal("Looking for files", Screen());
        progress.Reading(File("App/A.cs"), 12, 212);
        _time.Move(0.3);
        Assert.Equal("Reading files 12/212  App/A.cs", Screen());
        progress.Checking(Rule, 7, 18);
        _time.Move(0.3);
        Assert.Equal("Checking 7/18  INJ001 SQL built from values", Screen());
    }

    [Fact]
    public void The_seconds_go_on_during_a_long_step_and_start_again_with_the_next()
    {
        using var progress = Start();

        progress.Checking(Rule, 7, 18);
        _time.Move(6.5);
        Assert.Equal("Checking 7/18  INJ001 SQL built from values  6 s", Screen());
        _time.Move(60);
        Assert.Equal("Checking 7/18  INJ001 SQL built from values  66 s", Screen());
        progress.Checking(Rule, 8, 18);
        _time.Move(0.5);
        Assert.Equal("Checking 8/18  INJ001 SQL built from values", Screen());
    }

    [Fact]
    public void A_long_name_is_cut_but_the_seconds_stay()
    {
        _width = 40;
        using var progress = Start();

        progress.Reading(File(new string('a', 100) + ".cs"), 1, 1);
        _time.Move(5.1);

        Assert.Equal("Reading files 1/1  aaaaaaaaaaaa...  5 s", Screen()); // One less than the width, or it wraps.
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(6)]
    public void A_very_narrow_window_is_no_problem(int width)
    {
        _width = width;
        using var progress = Start();

        progress.Reading(File("App/A.cs"), 1, 1);
        _time.Move(5);

        Assert.True(Screen().Length <= width);
    }

    [Theory]
    [InlineData("a\u001b[31m.cs", "a?[31m.cs")]
    [InlineData("a\r\nb.cs", "a??b.cs")]
    [InlineData("\u202ecs.a", "?cs.a")] // Shows what follows from right to left.
    [InlineData("\u6587.cs", "?.cs")] // Two columns wide, so the line could wrap.
    [InlineData("caf\u00e9.cs", "caf\u00e9.cs")]
    public void Unusual_characters_in_a_name_cannot_disturb_the_line(string name, string shown)
    {
        using var progress = Start();

        progress.Reading(File(name), 1, 1);
        _time.Move(0.3);

        Assert.Equal($"Reading files 1/1  {shown}", Screen());
    }

    [Fact]
    public void The_line_is_gone_at_the_end_and_does_not_come_back()
    {
        var progress = Start();
        progress.Checking(Rule, 7, 18);
        _time.Move(3);

        progress.Dispose();
        var written = _output.ToString();
        _time.Move(3);

        Assert.Equal("", Screen());
        Assert.EndsWith("\r", written); // The report starts at the left.
        Assert.Equal(written, _output.ToString());
    }

    [Fact]
    public void A_terminal_that_fails_does_not_stop_the_scan()
    {
        var progress = new ConsoleProgress(_output, () => throw new IOException(), _time);

        progress.Checking(Rule, 7, 18);
        _time.Move(3);
        progress.Dispose();

        Assert.Equal("", _output.ToString());
    }

    private ConsoleProgress Start() => new(_output, () => _width, _time);

    private static SourceFile File(string relativePath) => new("C:/project/" + relativePath, relativePath);

    /// <summary>What a terminal shows: after a return, new text goes over the old.</summary>
    private string Screen()
    {
        var line = "";
        foreach (var part in _output.ToString().Split('\r'))
            line = part + (part.Length < line.Length ? line[part.Length..] : "");
        return line.TrimEnd();
    }
}
