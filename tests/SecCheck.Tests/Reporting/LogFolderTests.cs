using SecCheck.Reporting;

namespace SecCheck.Tests.Reporting;

public sealed class LogFolderTests : IDisposable
{
    private static readonly FixedTime Now = new(new DateTime(2026, 12, 26, 14, 2, 11));

    private readonly TestFolder _folder = new();

    private string Logs => Path.Combine(_folder.Root, "SecCheck", "logs");

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Only_the_newest_10_stay()
    {
        for (var day = 1; day <= 12; day++)
            Old($"seccheck-2026-11-{day:00}-120000.log", daysAgo: 13 - day);

        var name = Create();

        var left = Directory.GetFiles(Logs).Select(Path.GetFileName).Order().ToList();
        Assert.Equal(10, left.Count);
        Assert.Equal("seccheck-2026-11-04-120000.log", left[0]);
        Assert.Contains(name, left);
    }

    [Theory]
    [InlineData("notes.log")]
    [InlineData("seccheck.log")]
    [InlineData("seccheck-2026-11-01-120000.log.txt")]
    [InlineData("my-seccheck-2026-11-01-120000.log")]
    [InlineData("seccheck-2026-11-01.log")]
    public void Other_files_are_never_deleted(string name)
    {
        for (var day = 1; day <= 12; day++)
            Old($"seccheck-2026-11-{day:00}-120000.log", daysAgo: day);
        Old(name, daysAgo: 999);

        Create();

        Assert.True(File.Exists(Path.Combine(Logs, name)));
        Assert.Equal(11, Directory.GetFiles(Logs).Length);
    }

    [Fact]
    public void Runs_in_the_same_second_get_their_own_log()
    {
        var names = Enumerable.Range(0, 3).Select(_ => Create()).ToList();

        Assert.Equal(3, names.Distinct().Count());
        Assert.Equal(3, Directory.GetFiles(Logs).Length);
    }

    [Fact]
    public void The_new_log_stays_when_the_clock_went_back()
    {
        for (var day = 1; day <= 12; day++)
            Old($"seccheck-2027-11-{day:00}-120000.log", daysAgo: -day);

        Assert.True(File.Exists(Path.Combine(Logs, Create())));
    }

    [Fact]
    public void Each_line_can_be_read_while_the_run_goes_on()
    {
        var (path, writer) = LogFolder.TryCreate(Logs, Now)!.Value;
        using (writer)
        {
            writer.WriteLine("First");

            using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            Assert.Equal("First", reader.ReadLine());
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("SecCheck/logs")]
    public void Without_a_folder_of_the_user_there_is_no_log_in_the_current_one(string folder) =>
        Assert.Null(LogFolder.TryCreate(folder));

    [Fact]
    public void The_real_folder_is_a_full_path() => Assert.True(Path.IsPathFullyQualified(LogFolder.Default));

    private string Create()
    {
        var (path, writer) = LogFolder.TryCreate(Logs, Now)!.Value;
        writer.Dispose();
        return Path.GetFileName(path);
    }

    private void Old(string name, int daysAgo)
    {
        _folder.With($"SecCheck/logs/{name}", "");
        File.SetLastWriteTimeUtc(Path.Combine(Logs, name), DateTime.UtcNow.AddDays(-daysAgo));
    }
}
