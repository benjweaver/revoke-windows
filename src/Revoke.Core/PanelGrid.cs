namespace Revoke.Core;

/// <summary>Columns that behave alike, side by side, with what goes above them.</summary>
public sealed record PanelGroup(string Title, string Note, string Tip, IReadOnlyList<Pane> Panes);

/// <summary>Shared sizing and aggregate state for the panel grid.</summary>
public static class PanelGrid
{
    public const double ColumnWidth = 52;
    public const double AppWidth = 256;
    /// <summary>The shortest app name column worth showing on a narrow screen.</summary>
    public const double MinimumAppWidth = 120;
    public const double Padding = 48;

    /// <summary>The panel's columns, left to right. Running stands alone, without a title.</summary>
    public static readonly IReadOnlyList<PanelGroup> Groups =
    [
        new("", "", "", [Pane.Running]),
        new("Privacy", "Turn on in Settings",
            "Revoke can switch these off. Switching one on opens Windows Settings, because only you can grant access there.",
            [Pane.Screen, Pane.Camera, Pane.Microphone, Pane.Location]),
        new("Set by Revoke", "Switch both ways",
            "Revoke changes these itself, so they switch on and off right here.",
            [Pane.Startup, Pane.Service, Pane.Links, Pane.Network, Pane.Internet]),
    ];

    public static readonly Pane[] Columns = Groups.SelectMany(g => g.Panes).ToArray();

    /// <summary>Every switch, and the Revoke button at the end.</summary>
    public static int ColumnCount => Columns.Length + 1;
    public static double PreferredWidth => AppWidth + Padding + ColumnCount * ColumnWidth;
    public static double MinimumWidth => MinimumAppWidth + Padding + ColumnCount * ColumnWidth;

    /// <summary>The panel's width where this much is available: on a narrow screen, app names
    /// give way rather than the panel running off the edge.</summary>
    public static double WidthFor(double available) => Math.Min(PreferredWidth, Math.Max(MinimumWidth, available));

    /// <summary>Whether Revoke would take anything from an app.</summary>
    public static bool HasAccess(Row row) => row.Cells.Any(pair =>
        pair.Key != Pane.Running && pair.Value.Enabled && pair.Value.On);

    /// <summary>How many rows have a column's switch on, of those that have the switch.</summary>
    public static (int On, int Total) Count(IEnumerable<Row> rows, Pane pane)
    {
        var cells = rows.Select(r => r.Cells.GetValueOrDefault(pane)).OfType<Cell>().Where(c => c.Enabled).ToList();
        return (cells.Count(c => c.On), cells.Count);
    }

    public static readonly Pane[] AccessPanes = Enum.GetValues<Pane>().Where(p => p != Pane.Running).ToArray();
}
