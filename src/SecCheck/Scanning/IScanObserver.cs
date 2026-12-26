using SecCheck.Rules;

namespace SecCheck.Scanning;

/// <summary>
/// Hears about each step just before it starts, on the thread of the scan. It must be quick and never throw. The empty
/// methods are for observers that do not need that step.
/// </summary>
public interface IScanObserver
{
    void FoundFiles(int files, int envFiles)
    {
    }

    /// <param name="number">Counted from 1.</param>
    void Reading(SourceFile file, int number, int total);

    /// <param name="number">Counted from 1.</param>
    void Checking(RuleInfo rule, int number, int total);

    void Checked(RuleInfo rule, int findings)
    {
    }

    void Noted(Gap gap)
    {
    }

    /// <summary>A rule stopped. The message of <paramref name="error"/> can quote scanned text, so never show it.</summary>
    void Crashed(Exception error)
    {
    }
}
