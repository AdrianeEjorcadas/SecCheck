namespace SecCheck.Rules;

/// <summary>Ordered, so that a threshold can be compared with <c>&gt;=</c>.</summary>
public enum Severity
{
    Low,
    Medium,
    High,
    Critical
}
