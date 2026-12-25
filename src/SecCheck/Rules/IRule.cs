using SecCheck.Scanning;

namespace SecCheck.Rules;

public interface IRule
{
    RuleInfo Info { get; }

    IEnumerable<Finding> Check(ScanContext context);
}
