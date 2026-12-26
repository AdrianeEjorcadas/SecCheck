using SecCheck.Rules;

namespace SecCheck.Scanning;

/// <summary>Hears about each step just before it starts, on the thread of the scan. It must be quick and never throw.</summary>
public interface IScanObserver
{
    /// <param name="number">Counted from 1.</param>
    void Reading(SourceFile file, int number, int total);

    /// <param name="number">Counted from 1.</param>
    void Checking(RuleInfo rule, int number, int total);
}
