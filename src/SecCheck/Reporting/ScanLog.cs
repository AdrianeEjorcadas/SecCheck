using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using SecCheck.Rules;
using SecCheck.Scanning;

namespace SecCheck.Reporting;

/// <summary>
/// Writes what a run does, to find out later why it was slow or stopped. People share logs, so it never gets scanned
/// text, the message of an exception or the full path of a file.
/// </summary>
/// <param name="output">
/// Must pass on each line at once. After a stack overflow nothing more is written, and the last line names the cause.
/// </param>
public sealed class ScanLog(TextWriter output, TimeProvider? time = null) : IScanObserver, IDisposable
{
    private const int MaxFrames = 30;

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly long _started = (time ?? TimeProvider.System).GetTimestamp();

    /// <summary>True when a line could not be written. The log then stops, but the scan goes on.</summary>
    public bool HasFailed { get; private set; }

    public void Begin(string project, string options)
    {
        var version = typeof(ScanLog).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!;
        var now = _time.GetLocalNow().ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);
        WriteLine($"{now}  SecCheck {version.InformationalVersion}");
        WriteLine($"{RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSDescription}");
        WriteLine($"Project: {project}, {options}");
    }

    public void Step(string text)
    {
        var elapsed = _time.GetElapsedTime(_started).TotalSeconds.ToString("0.000", CultureInfo.InvariantCulture);
        WriteLine($"{elapsed,8}  {text}");
    }

    public void FoundFiles(int files, int envFiles) =>
        Step($"Found files: {files}, and .env files that stay closed: {envFiles}");

    public void Reading(SourceFile file, int number, int total) =>
        Step($"Reading {number}/{total} {file.RelativePath}");

    public void Checking(RuleInfo rule, int number, int total) => Step($"{rule.Id} started ({number}/{total})");

    public void Checked(RuleInfo rule, int findings) => Step($"{rule.Id} finished, findings: {findings}");

    public void Noted(Gap gap) => Step($"{(gap.IsFailure ? "FAILED" : "Not checked")}: {gap.Message}");

    public void Crashed(Exception error)
    {
        for (var current = error; current is not null; current = current.InnerException)
        {
            Step($"{(current == error ? "Error" : "Caused by")}: {current.GetType().Name}");
            var frames = new StackTrace(current, fNeedFileInfo: true).GetFrames();
            foreach (var frame in frames.Take(MaxFrames))
                WriteLine($"            at {Describe(frame)}");
            if (frames.Length > MaxFrames)
                WriteLine($"            and {frames.Length - MaxFrames} more");
        }
    }

    public void Dispose()
    {
        try
        {
            output.Dispose();
        }
        catch (IOException)
        {
            HasFailed = true;
        }
    }

    /// <summary>Such as "BuiltText.PartsOf (BuiltText.cs:120)". The name of the method stays when there is no .pdb.</summary>
    private static string Describe(StackFrame frame)
    {
        var name = frame.GetMethod() is { } method ? $"{NameOf(method.DeclaringType)}{method.Name}" : "unknown";
        if (frame.GetFileName() is not { } file)
            return name;

        // The path is from the computer that built SecCheck, so it can have the other kind of separator.
        return $"{name} ({file[(file.LastIndexOfAny(['/', '\\']) + 1)..]}:{frame.GetFileLineNumber()})";
    }

    private static string NameOf(Type? type) => type is null ? "" : $"{NameOf(type.DeclaringType)}{type.Name}.";

    private void WriteLine(string text)
    {
        if (HasFailed)
            return;

        try
        {
            output.WriteLine(Clean(text));
        }
        catch (IOException)
        {
            HasFailed = true; // Such as a full disk.
        }
    }

    /// <summary>A file name on Linux can contain a line break, and then look like a line of this log.</summary>
    private static string Clean(string text) => string.Concat(text.Select(c => IsUnsafe(c) ? '?' : c));

    private static bool IsUnsafe(char c) => char.GetUnicodeCategory(c) is UnicodeCategory.Control
        or UnicodeCategory.Format // Can turn the direction of the text.
        or UnicodeCategory.LineSeparator
        or UnicodeCategory.ParagraphSeparator;
}
