namespace SecCheck.Rules.Secrets;

/// <summary>
/// A secret in a text. It is a class and not a record, because the ToString of a record would show the value.
/// </summary>
public sealed class FoundSecret(string subject, string description, int line, string value)
{
    public string Subject { get; } = subject;

    public string Description { get; } = description;

    public int Line { get; } = line;

    /// <summary>Only to compare it with another one. It must never reach a finding.</summary>
    public string Value { get; } = value;

    public override string ToString() => Subject;
}
