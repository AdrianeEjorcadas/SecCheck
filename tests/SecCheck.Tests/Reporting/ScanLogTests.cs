using SecCheck.Reporting;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Reporting;

public sealed class ScanLogTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);
    private readonly StringWriter _output = new();
    private readonly ManualTime _time = new();
    private readonly ScanLog _log;

    public ScanLogTests() => _log = new ScanLog(_output, _time);

    private string[] Lines => _output.ToString().Split(_output.NewLine, StringSplitOptions.RemoveEmptyEntries);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Each_step_has_its_time()
    {
        _folder.With("App/A.cs", "class A;").With("App/.env", "PASSWORD=x");

        Scan(new FakeRule("ONE", () => _time.Move(1.5), findings: 2), new FakeRule("TWO", () => { }));

        Assert.Equal(
            [
                "   0.000  Found files: 2, and .env files that stay closed: 1",
                "   0.000  Reading 1/2 App/App.csproj",
                "   0.000  Reading 2/2 App/A.cs",
                "   0.000  ONE started (1/2)",
                "   1.500  ONE finished, findings: 2",
                "   1.500  TWO started (2/2)",
                "   1.500  TWO finished, findings: 0"
            ],
            Lines);
    }

    [Fact]
    public void A_line_is_there_before_its_step_starts()
    {
        var last = "";

        Scan(new FakeRule("ONE", () => last = Lines[^1]));

        Assert.EndsWith("ONE started (1/1)", last);
    }

    [Fact]
    public void What_was_not_checked_and_what_failed_is_there_once()
    {
        _folder.With("App/Broken.csproj", "<Project");

        Scan(new NotingRule(), new NotingRule());

        Assert.Single(Lines, line => line.EndsWith("  FAILED: App/Broken.csproj is not valid XML"));
        Assert.Single(Lines, line => line.EndsWith("  Not checked: Something"));
    }

    [Fact]
    public void A_crash_shows_where_it_was_but_not_its_message_or_a_full_path()
    {
        Scan(new FakeRule("ONE", () => Fail("s3cret from the scanned file")), new FakeRule("TWO", () => { }));

        var text = _output.ToString();
        Assert.Contains("FAILED: Rule ONE stopped with InvalidOperationException", text);
        Assert.Contains("  Error: InvalidOperationException", text);
        Assert.Contains("  Caused by: FormatException", text);
        Assert.Matches(@"at ScanLogTests\.Fail \(ScanLogTests\.cs:\d+\)", text);
        Assert.Contains("TWO finished", text);
        Assert.DoesNotContain("s3cret", text);
        Assert.DoesNotContain(":\\", text);
        Assert.DoesNotContain("/ScanLogTests.cs", text);
    }

    [Fact]
    public void A_very_deep_crash_stays_short()
    {
        _log.Crashed(Assert.Throws<FormatException>(() => Deep(200)));

        Assert.True(Lines.Length < 40);
        Assert.Matches("and [0-9]+ more", Lines[^1]);

        static int Deep(int level) => level == 0 ? throw new FormatException() : Deep(level - 1) + 1;
    }

    [Theory]
    [InlineData("a\r\n   9.000  Finished.cs")]
    [InlineData("a\u2028b.cs")]
    [InlineData("a\u202eb.cs")]
    [InlineData("a\u001b[31m.cs")]
    public void A_file_name_cannot_fake_a_line(string name)
    {
        _log.Reading(new SourceFile(name, name), 1, 1);

        Assert.DoesNotContain(Assert.Single(Lines), c => c is '\r' or '\n' or '\u2028' or '\u202e' or '\u001b');
    }

    [Fact]
    public void The_first_lines_name_the_version_the_project_and_the_options()
    {
        _log.Begin("Shop", "online: no");

        Assert.Matches(@"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d\d:\d\d  SecCheck \d+\.\d+\.\d+", Lines[0]);
        Assert.StartsWith(".NET ", Lines[1]);
        Assert.Equal("Project: Shop, online: no", Lines[2]);
    }

    [Fact]
    public void A_full_disk_does_not_stop_the_scan()
    {
        using var log = new ScanLog(new FullDisk(), _time);

        var result = Scanner.Scan(_folder.Root, [new FakeRule("ONE", () => { }, findings: 1)], log);

        Assert.Single(result.Findings);
        Assert.True(result.IsComplete);
        Assert.True(log.HasFailed);
    }

    private static void Fail(string text)
    {
        try
        {
            throw new FormatException(text);
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException(text, e);
        }
    }

    private void Scan(params IRule[] rules) => Scanner.Scan(_folder.Root, rules, _log);

    private sealed class FakeRule(string id, Action run, int findings = 0) : IRule
    {
        public RuleInfo Info { get; } = new(id, "Fake", "Why", "Fix");

        public IEnumerable<Finding> Check(ScanContext context)
        {
            run();
            return Enumerable.Range(1, findings)
                .Select(line => new Finding(Info, Severity.Low, context.Files[0], line, "subject", "Found"));
        }
    }

    private sealed class NotingRule : IRule
    {
        public RuleInfo Info { get; } = new("NOTE", "Fake", "Why", "Fix");

        public IEnumerable<Finding> Check(ScanContext context)
        {
            context.AddLimit("Something");
            return [];
        }
    }

    private sealed class FullDisk : StringWriter
    {
        public override void WriteLine(string? value) => throw new IOException();

        protected override void Dispose(bool disposing) => throw new IOException();
    }
}
