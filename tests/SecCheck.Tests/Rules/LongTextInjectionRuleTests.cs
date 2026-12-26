using SecCheck.Rules;
using SecCheck.Rules.Injection;

namespace SecCheck.Tests.Rules;

/// <summary>Generated code can have texts of thousands of parts. Reading them must neither take minutes nor crash.</summary>
public sealed class LongTextInjectionRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData(" + a + \"x\"")]
    [InlineData(" + \"x\"")]
    [InlineData(" + $\"{a}\"")]
    public async Task Long_chain_is_read(string part)
    {
        var finding = Assert.Single(await Scan($"""Run("SELECT x FROM users WHERE y = " + a{Repeat(part, 5_000)} + b);"""));

        Assert.Equal("Users.Find SELECT users", finding.Subject);
        Assert.Contains("a and b", finding.Message);
    }

    [Theory]
    [InlineData("a ?? ")]
    [InlineData("b == \"\" ? a : ")]
    public async Task Long_list_of_choices_is_read(string choice)
    {
        var finding = Assert.Single(await Scan($"""Run("SELECT x FROM users WHERE y = " + ({Repeat(choice, 5_000)}b));"""));

        Assert.Contains("a and b", finding.Message);
    }

    [Fact]
    public async Task Text_that_doubles_on_each_line_is_read()
    {
        var lines = Enumerable.Range(1, 60).Select(i => $"var t{i} = t{i - 1} + t{i - 1};");

        var findings = await Scan($"""var t0 = "x" + a; {string.Concat(lines)} Run("DELETE FROM users WHERE y = " + t60 + b);""");

        Assert.Contains("a and b", Assert.Single(findings).Message);
    }

    [Fact]
    public async Task Variables_that_are_made_from_each_other_are_read()
    {
        var lines = Enumerable.Range(0, 60).Select(i => $"t{i} = t{(i + 1) % 60} + t{(i + 1) % 60} + v{i};");

        var findings = await Scan(string.Concat(lines) + """Run("DELETE FROM users WHERE y = " + t30 + b);""");

        // v0 to v59, and b.
        Assert.Contains("and 59 more values", Assert.Single(findings).Message);
    }

    [Theory]
    [InlineData("""Run("DELETE FROM users WHERE y = " + first);""")]
    [InlineData("""Run("DELETE FROM users WHERE y = " + second);""")]
    [InlineData("""Run("x" + first); Run("DELETE FROM users WHERE y = " + second);""")]
    [InlineData("""Run("x" + second); Run("DELETE FROM users WHERE y = " + first);""")]
    public async Task Order_of_reading_does_not_hide_a_value(string code)
    {
        var findings = await Scan("first = second + a; second = first + b; " + code);

        Assert.Matches("a and b|b and a", Assert.Single(findings).Message);
    }

    [Fact]
    public async Task Variable_that_grows_on_many_lines_is_read()
    {
        var findings = await Scan($"""var sql = "SELECT x FROM users WHERE y = "; {Repeat("sql += \"x\" + a;\n", 3_000)}""");

        Assert.Equal(3_000, findings.Count);
    }

    [Fact]
    public async Task Value_after_a_very_long_text_is_found()
    {
        var finding = Assert.Single(await Scan($"""Run("DELETE FROM users WHERE y = '{new string('x', 200_000)}'" + a);"""));

        Assert.Contains("puts a into", finding.Message);
    }

    [Fact]
    public async Task Long_command_is_read()
    {
        var code = $"""System.Diagnostics.Process.Start("cmd", "/c " + a{Repeat(" + \"x\"", 5_000)} + b);""";

        Assert.Contains("a and b", Assert.Single(await Scan(code, new CommandInjectionRule())).Message);
    }

    private static string Repeat(string text, int count) => string.Concat(Enumerable.Repeat(text, count));

    /// <summary>Fails after a while, because a text that is read again and again would never end.</summary>
    private async Task<IReadOnlyList<Finding>> Scan(string code, IRule? rule = null)
    {
        _folder.With("App/Users.cs", $$"""class Users { void Find(string a, string b) { {{code}} } }""");
        var result = await Task.Run(() => _folder.Scan(rule ?? new SqlInjectionRule())).WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(result.IsComplete);
        return result.Findings;
    }
}
