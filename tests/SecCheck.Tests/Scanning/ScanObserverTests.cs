using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Tests.Scanning;

public sealed class ScanObserverTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);
    private readonly List<string> _steps = [];

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Each_file_and_rule_is_announced_with_its_number()
    {
        _folder.With("App/B.cs", "class B;").With("App/A.cs", "class A;").With("web/a.ts", "const a = 1;")
            .With("App/notes.txt", "Not code, so it is not read here");

        Scan(new FakeRule("ONE", _steps), new FakeRule("TWO", _steps));

        Assert.Equal(
            [
                "Reading App/App.csproj 1/4", "Reading App/A.cs 2/4", "Reading App/B.cs 3/4", "Reading web/a.ts 4/4",
                "Checking ONE 1/2", "ONE runs", "Checking TWO 2/2", "TWO runs"
            ],
            _steps);
    }

    [Fact]
    public void Files_and_rules_that_fail_count_too()
    {
        _folder.With("App/Broken.csproj", "<Project").With("App/A.cs", "class A;");

        Scan(new FakeRule("ONE", _steps, crashes: true), new FakeRule("TWO", _steps));

        Assert.Equal(
            [
                "Reading App/App.csproj 1/3", "Reading App/Broken.csproj 2/3", "Reading App/A.cs 3/3",
                "Checking ONE 1/2", "ONE runs", "Checking TWO 2/2", "TWO runs"
            ],
            _steps);
    }

    [Fact]
    public void Env_files_are_not_announced_because_they_stay_closed()
    {
        _folder.With("App/.env", "PASSWORD=x");

        Scan();

        Assert.Equal(["Reading App/App.csproj 1/1"], _steps);
    }

    private void Scan(params IRule[] rules) => Scanner.Scan(_folder.Root, rules, new Recorder(_steps));

    private sealed class Recorder(List<string> steps) : IScanObserver
    {
        public void Reading(SourceFile file, int number, int total) =>
            steps.Add($"Reading {file.RelativePath} {number}/{total}");

        public void Checking(RuleInfo rule, int number, int total) => steps.Add($"Checking {rule.Id} {number}/{total}");
    }

    private sealed class FakeRule(string id, List<string> steps, bool crashes = false) : IRule
    {
        public RuleInfo Info { get; } = new(id, "Fake", "Why", "Fix");

        public IEnumerable<Finding> Check(ScanContext context)
        {
            steps.Add($"{id} runs");
            return crashes ? throw new InvalidOperationException() : [];
        }
    }
}
