namespace Revoke.Core;

/// <summary>How the panel words access that's on only for now, given by saying yes when an
/// app asked, and the status line that goes with it.</summary>
public static class Allowances
{
    /// <summary>Whole minutes left, rounded up so the last minute reads "1" and never "0".</summary>
    public static int MinutesLeft(DateTimeOffset end, DateTimeOffset now) =>
        Math.Max(1, (int)Math.Ceiling((end - now).TotalMinutes));

    /// <summary>The time left, short enough to sit inside a switch: "38m", "2h", "1h33".</summary>
    public static string Compact(int minutes) =>
        minutes < 60 ? $"{minutes}m" : minutes % 60 == 0 ? $"{minutes / 60}h" : $"{minutes / 60}h{minutes % 60:00}";

    /// <summary>One short sentence for the panel's title line and the tray icon, from the
    /// names of the watched apps each thing is true of. "Stopped" is only said when nothing
    /// is on for now either: the panel lists that access right under this line.</summary>
    public static string Status(IReadOnlyList<string> running, IReadOnlyList<string> screen, IReadOnlyList<string> onForNow) =>
        running.Count > 0 ? $"{Model.List(running)} {(running.Count == 1 ? "is" : "are")} running"
        : screen.Count > 0 ? $"{Model.List(screen)} can capture the screen"
        : onForNow.Count > 0 ? $"{Model.List(onForNow)} {(onForNow.Count == 1 ? "has" : "have")} access for now"
        : "Watched apps are stopped";
}
