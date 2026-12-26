namespace SecCheck.Tests;

/// <summary>Time that only moves when a test says so. Timers then run on the thread of the test.</summary>
public sealed class ManualTime : TimeProvider
{
    private readonly List<ManualTimer> _timers = [];
    private TimeSpan _now;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp() => _now.Ticks;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(() => callback(state), _now + dueTime, period);
        _timers.Add(timer);
        return timer;
    }

    public void Move(double seconds)
    {
        var end = _now + TimeSpan.FromSeconds(seconds);
        while (_timers.Where(t => !t.IsStopped && t.Next <= end).MinBy(t => t.Next) is { } timer)
        {
            _now = timer.Next;
            timer.Run();
        }

        _now = end;
    }

    private sealed class ManualTimer(Action run, TimeSpan next, TimeSpan period) : ITimer
    {
        public TimeSpan Next { get; private set; } = next;

        public bool IsStopped { get; private set; }

        public void Run()
        {
            Next += period;
            run();
        }

        public bool Change(TimeSpan dueTime, TimeSpan newPeriod) => throw new NotSupportedException();

        public void Dispose() => IsStopped = true;

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
