using SecCheck.Scanning;

namespace SecCheck.Reporting;

public interface IReporter
{
    void Write(ScanResult result, TextWriter output);
}
