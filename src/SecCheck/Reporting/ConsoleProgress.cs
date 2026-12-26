using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

/// <summary>
/// One line that says what the scan is doing. Only the timer writes it, so the seconds go on during a long step, and
/// thousands of small files cost nothing.
/// </summary>
public sealed class ConsoleProgress : IScanObserver, IDisposable
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(0.3);

    private readonly TextWriter _output;
    private readonly Func<int> _width;
    private readonly TimeProvider _time;
    private readonly ITimer _timer;
    private readonly Lock _lock = new(); // The timer has its own thread.

    private string _step = "Looking for files";
    private long _started;
    private int _shownLength;
    private bool _isDone;

    /// <param name="width">Asked each time, because a window can change its size.</param>
    public ConsoleProgress(TextWriter output, Func<int> width, TimeProvider? time = null)
    {
        _output = output;
        _width = width;
        _time = time ?? TimeProvider.System;
        _started = _time.GetTimestamp();
        _timer = _time.CreateTimer(_ => Show(), null, Interval, Interval);
    }

    public void Reading(SourceFile file, int number, int total) =>
        Begin($"Reading files {number}/{total}  {file.RelativePath}");

    public void Checking(RuleInfo rule, int number, int total) =>
        Begin($"Checking {number}/{total}  {rule.Id} {rule.Title}");

    /// <summary>Removes the line, so that the report starts on an empty one.</summary>
    public void Dispose()
    {
        _timer.Dispose();
        lock (_lock)
        {
            if (!_isDone && _shownLength > 0)
                TryWrite(() => $"\r{new string(' ', _shownLength)}\r");
            _isDone = true; // The timer can still be waiting for the lock.
        }
    }

    private void Begin(string step)
    {
        lock (_lock)
        {
            _step = step;
            _started = _time.GetTimestamp();
        }
    }

    private void Show()
    {
        lock (_lock)
        {
            if (!_isDone)
                TryWrite(NextLine);
        }
    }

    private string NextLine()
    {
        var seconds = (int)_time.GetElapsedTime(_started).TotalSeconds;
        var ending = seconds > 0 ? $"  {seconds} s" : "";
        var space = Math.Max(0, _width() - 1); // A full line would wrap, and a return only goes back one line.
        var line = Cut(Cut(Clean(_step), space - ending.Length) + ending, space);

        var text = $"\r{line.PadRight(Math.Min(_shownLength, space))}"; // The spaces cover the rest of a longer line.
        _shownLength = line.Length;
        return text;
    }

    /// <summary>An error on the thread of the timer would end the program, only because a line could not be shown.</summary>
    private void TryWrite(Func<string> text)
    {
        try
        {
            _output.Write(text());
        }
        catch (IOException)
        {
            _isDone = true;
        }
    }

    private static string Cut(string text, int length) =>
        text.Length <= length ? text : length > 3 ? $"{text[..(length - 3)]}..." : "";

    /// <summary>
    /// Names come from the scanned project. After the Latin letters come characters that take no or two columns, or turn
    /// the direction of the text. The report shows those names in full.
    /// </summary>
    private static string Clean(string text) =>
        string.Concat(text.Select(c => char.IsControl(c) || c >= '\u0300' ? '?' : c));
}
