using SecCheck.Rules;
using SecCheck.Rules.Injection;

namespace SecCheck.Tests.Rules;

public sealed class CommandInjectionRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("""Process.Start("cmd.exe", "/c ping " + host);""", "cmd")]
    [InlineData("""Process.Start("/bin/bash", $"-c \"ping {host}\"");""", "bash")]
    [InlineData("""Process.Start(@"C:\Windows\System32\cmd.exe", host);""", "cmd")]
    [InlineData("""var info = new ProcessStartInfo("powershell") { Arguments = "ping " + host };""", "powershell")]
    [InlineData("""var info = new ProcessStartInfo { FileName = "cmd", Arguments = $"/c ping {host}" };""", "cmd")]
    [InlineData("""ProcessStartInfo info = new(); info.Arguments = "/c " + host; info.FileName = "cmd";""", "cmd")]
    [InlineData("""var p = new Process(); p.StartInfo.FileName = "cmd"; p.StartInfo.Arguments = "/c " + host;""", "cmd")]
    [InlineData("""var p = new Process { StartInfo = new ProcessStartInfo("sh", "-c " + host) };""", "sh")]
    [InlineData("""var command = "ping " + host; Process.Start("sh", ["-c", command]);""", "sh")]
    [InlineData("""var info = new ProcessStartInfo("sh"); info.ArgumentList.Add("-c"); info.ArgumentList.Add(host);""", "sh")]
    [InlineData("""var info = new ProcessStartInfo("sh") { ArgumentList = { "-c", host } };""", "sh")]
    public void Value_in_a_shell_command_is_high(string code, string shell)
    {
        var finding = Assert.Single(Scan(code));

        Assert.Equal((Severity.High, $"Network.Ping {shell}"), (finding.Severity, finding.Subject));
        Assert.Contains($"puts host into a command for {shell}", finding.Message);
    }

    [Theory]
    [InlineData("""Process.Start("ping", "-n 1 " + host);""", "ping")]
    [InlineData("""Process.Start("ping", host);""", "ping")]
    [InlineData("""var text = host; Process.Start("ping", text);""", "ping")]
    [InlineData("""var info = new ProcessStartInfo("git") { Arguments = $"log {host}" };""", "git")]
    [InlineData("""Process.Start(tool, $"log {host}");""", "another program")]
    public void Value_in_the_argument_text_of_another_program_is_medium(string code, string program)
    {
        var finding = Assert.Single(Scan(code));

        Assert.Equal((Severity.Medium, $"Network.Ping {program}"), (finding.Severity, finding.Subject));
        Assert.Contains($"puts host into the argument text of {program}", finding.Message);
    }

    [Theory]
    [InlineData("""Process.Start("ping", ["-n", "1", host]);""")]
    [InlineData("""Process.Start("ping", new[] { host });""")]
    [InlineData("""Process.Start("ping", items);""")]
    [InlineData("""var info = new ProcessStartInfo("ping", Options); info.ArgumentList.Add(host);""")]
    [InlineData("""foreach (var item in (string[])["-n", host]) info2.ArgumentList.Add(item);""")]
    [InlineData("""var made = MakeOptions(host); Process.Start("ping", made);""")] // Could be a list.
    [InlineData("""Process.Start("cmd.exe", "/c dir");""")]
    [InlineData("""Process.Start("cmd.exe", $"/c ping -n {count} localhost");""")]
    [InlineData("""Process.Start(host);""")]
    [InlineData("""timer.Start("cmd", host); mail.Arguments = "x" + host;""")]
    public void Separate_arguments_and_fixed_commands_are_safe(string code) => Assert.Empty(Scan(code));

    [Fact]
    public void Test_project_is_low()
    {
        _folder.With("T/T.csproj", TestFolder.TestProject)
            .With("T/Tests.cs", """class Tests { void Run(string t) => Process.Start("cmd", "/c " + t); }""");

        Assert.Equal(Severity.Low, Assert.Single(Scan("")).Severity);
    }

    private IReadOnlyList<Finding> Scan(string code) => _folder
        .With("App/Network.cs", $$"""
            class Network
            {
                private static readonly string[] Options = ["-n", "1"];

                void Ping(string host, string tool, int count, IEnumerable<string> items)
                {
                    {{code}}
                }
            }
            """)
        .Scan(new CommandInjectionRule()).Findings;
}
