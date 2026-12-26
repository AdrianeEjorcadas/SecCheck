using System.Text;
using SecCheck.Rules;
using SecCheck.Rules.Injection;
using SecCheck.Rules.Secrets;
using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class DeepFileTests : IDisposable
{
    private const string Unsafe = """void Real(string v) { db.Run("SELECT a FROM t WHERE b = " + v); }""";

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("object D(object v) => ", "f(", "v", ")", ";", 1_000)]
    [InlineData("object D(object v) => ", "f(", "v", ")", ";", 100_000)]
    [InlineData("object D(object v) => ", "(", "v", ")", ";", 100_000)]
    [InlineData("object D(object v) => ", "(", "v", "", ";", 100_000)]
    [InlineData("object D(object v) => ", "[", "", "]", ";", 100_000)]
    [InlineData("object D(object v) => ", "$\"{", "v", "}\"", ";", 100_000)]
    [InlineData("void D() ", "{", "", "}", "", 100_000)]
    [InlineData("object D(object v) => ", "x => ", "v", "", ";", 200_000)] // Without brackets, the parser itself gives up.
    public void Too_deep_file_is_reported_and_the_others_are_checked(
        string before, string open, string middle, string close, string after, int depth)
    {
        _folder.With("App/Deep.cs", $"class A {{ {before}{Repeat(open, depth)}{middle}{Repeat(close, depth)}{after} }}")
            .With("App/Real.cs", $"class B {{ {Unsafe} }}");

        var result = _folder.Scan(new SqlInjectionRule());

        Assert.Equal("Real.cs", Assert.Single(result.Findings).File.Name);
        Assert.Contains(new Gap("Could not read App/Deep.cs as C#. The code is nested too deeply", true), result.Gaps);
        Assert.False(result.IsComplete);
    }

    [Theory]
    [InlineData("object D(object v) => ", "f(", "v", ")", ";", 400)]
    [InlineData("object D(object v) => ", "(", "v", ")", ";", 400)]
    [InlineData("void D() ", "{", "", "}", "", 400)]
    [InlineData("void D() { ", "f(() => { ", "", " });", " }", 160)]
    [InlineData("string D(int a) => ", "a == 1 ? \"x\" : ", "\"\"", "", ";", 5_000)]
    [InlineData("object D(object v) => v", "?.B", "", "", ";", 10_000)]
    [InlineData("void D(int a) { ", "if (a == 1) { } else ", "{ }", "", " }", 5_000)]
    [InlineData("object D(object v) => v", ".B()", "", "", ";", 20_000)]
    [InlineData("char[] D = [", "'(', ", "", "", "];", 2_000)]
    [InlineData("string D = \"", "(", "", "", "\";", 2_000)]
    [InlineData("string D = $\"", "(", "", "", "\";", 400)]
    [InlineData("// ", "({[", "", "", "\n", 2_000)]
    [InlineData("string[] D = [", "$\"{1}\", ", "", "", "];", 2_000)]
    public void File_that_can_be_read_is_checked(
        string before, string open, string middle, string close, string after, int depth)
    {
        _folder.With("App/Deep.cs", $"class A {{ {before}{Repeat(open, depth)}{middle}{Repeat(close, depth)}{after} {Unsafe} }}");

        var result = _folder.Scan(new SqlInjectionRule());

        Assert.Single(result.Findings);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public void Known_token_in_a_too_deep_file_is_still_found()
    {
        _folder.With("App/Deep.cs", $"class A {{ string t = \"ghp_{new string('1', 36)}\"; object D = {Repeat("(", 1_000)}1{Repeat(")", 1_000)}; }}");

        Assert.Equal("SEC002", Assert.Single(_folder.Scan([.. RuleSet.All]).Findings).Rule.Id);
    }

    [Fact]
    public void Too_deep_old_version_is_named()
    {
        _folder.With("App/Deep.cs", $"class A {{ object D = {Repeat("(", 1_000)}1{Repeat(")", 1_000)}; }}").WithGit().Commit();
        _folder.With("App/Deep.cs", "class A { }").Commit();

        var gap = Assert.Single(_folder.Scan(new HistorySecretRule()).Gaps, gap => gap.Message.Contains("Deep.cs"));

        Assert.Contains("could not be read completely", gap.Message);
    }

    private static string Repeat(string text, int count) => new StringBuilder().Insert(0, text, count).ToString();
}
