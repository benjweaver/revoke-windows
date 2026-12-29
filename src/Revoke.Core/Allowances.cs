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

    /// <summary>Network switches on a row that can start a timer right now.</summary>
    public static List<Pane> AvailableTimers(Row row, bool helperRunning)
    {
        if (!helperRunning) return [];
        var result = new List<Pane>();
        if (row.Cells.TryGetValue(Pane.Network, out var local) && local.Enabled && !local.On)
            result.Add(Pane.Network);
        if (row.Cells.TryGetValue(Pane.Internet, out var internet) && internet.Enabled && !internet.On)
            result.Add(Pane.Internet);
        return result;
    }

    /// <summary>A stale panel must never extend or clear an expired or replaced timer.</summary>
    public static bool Matches(DateTimeOffset? currentDeadline, DateTimeOffset expectedEnd, DateTimeOffset now) =>
        expectedEnd > now && currentDeadline == expectedEnd;

    /// <summary>Splits blocked/limited apps into those that get a profile timer and those lifted
    /// without a timer (or without the helper, which timers require).</summary>
    public static (List<(Client Client, int Minutes)> Timed, List<Client> Ongoing) LiftingNetwork(
        IEnumerable<Client> blockedClients,
        Func<string, int?> profileMinutes,
        bool helperRunning)
    {
        var timed = new List<(Client Client, int Minutes)>();
        var ongoing = new List<Client>();
        foreach (var client in blockedClients)
        {
            if (helperRunning && profileMinutes(client.Key) is { } minutes)
                timed.Add((client, minutes));
            else
                ongoing.Add(client);
        }
        return (timed, ongoing);
    }

    /// <summary>One short sentence for the panel's title line and the tray icon, from the
    /// names of the watched apps each thing is true of. "Stopped" is only said when nothing
    /// is on for now either: the panel lists that access right under this line.</summary>
    public static string Status(IReadOnlyList<string> running, IReadOnlyList<string> screen, IReadOnlyList<string> onForNow) =>
        running.Count > 0 ? $"{Model.List(running)} {(running.Count == 1 ? "is" : "are")} running"
        : screen.Count > 0 ? $"{Model.List(screen)} can capture the screen"
        : onForNow.Count > 0 ? $"{Model.List(onForNow)} {(onForNow.Count == 1 ? "has" : "have")} access for now"
        : "Watched apps are stopped";
}
