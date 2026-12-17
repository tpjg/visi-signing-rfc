namespace Visi.Signing;

/// <summary>The only source of time. The offset survives a restart, because the CRLs on disk depend on it.</summary>
public sealed class SimClock(string? file = null) : TimeProvider
{
    private TimeSpan _offset = file != null && File.Exists(file) ? TimeSpan.Parse(File.ReadAllText(file)) : TimeSpan.Zero;

    public bool IsShifted => _offset != TimeSpan.Zero;
    public DateTime Now => GetUtcNow().UtcDateTime is var t ? t.AddTicks(-(t.Ticks % TimeSpan.TicksPerSecond)) : default;
    public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + _offset;

    public void MoveTo(DateTime time)
    {
        _offset = time - System.GetUtcNow().UtcDateTime;
        if (file != null) File.WriteAllText(file, _offset.ToString());
    }
}
