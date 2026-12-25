namespace SecCheck.Tests;

public sealed class FixedTime(DateTime today) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => new(today, TimeSpan.Zero);
}
