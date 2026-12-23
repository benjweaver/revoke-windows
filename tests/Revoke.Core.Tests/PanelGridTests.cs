using Xunit;

namespace Revoke.Core.Tests;

public class PanelGridTests
{
    [Fact]
    public void LayoutKeepsRoomForAppAndSwitchColumns()
    {
        Assert.Equal(11, PanelGrid.ColumnCount);
        Assert.Equal(876, PanelGrid.PreferredWidth);
        Assert.Equal(256, PanelGrid.PreferredWidth - PanelGrid.Padding - PanelGrid.ColumnCount * PanelGrid.ColumnWidth);
        Assert.DoesNotContain(Pane.Running, PanelGrid.AccessPanes);
        Assert.Contains(Pane.Internet, PanelGrid.AccessPanes);
    }

    [Theory]
    [InlineData(Pane.Running, true, true, false)]
    [InlineData(Pane.Internet, true, true, true)]
    [InlineData(Pane.Camera, true, false, false)]
    [InlineData(Pane.Links, false, true, false)]
    [InlineData(Pane.Links, true, true, true)]
    [InlineData(Pane.Service, true, true, true)]
    public void RevokeCoversOnlyRevocableAccess(Pane pane, bool on, bool enabled, bool expected)
    {
        var row = new Row(Client.Package("Test_test"), "Test", "", null, true,
            new Dictionary<Pane, Cell> { [pane] = new(on, false, enabled, false, false, "") },
            0, false, [], [], null);
        Assert.Equal(expected, PanelGrid.HasAccess(row));
    }

    [Fact]
    public void EveryPaneHasOneColumn() =>
        Assert.Equal(Enum.GetValues<Pane>().Order(), PanelGrid.Columns.Order());

    [Fact]
    public void PrivacyColumnsAreTheOnesOnlySettingsCanGrant() =>
        Assert.All(PanelGrid.Groups, g => Assert.All(g.Panes, p => Assert.Equal(g.Title == "Privacy", Model.CapabilityOf(p) is not null)));

    [Theory]
    [InlineData(2000, 876)]
    [InlineData(800, 800)]
    [InlineData(500, 740)]
    public void NarrowsToTheScreenButKeepsEveryColumn(double available, double expected) =>
        Assert.Equal(expected, PanelGrid.WidthFor(available));

    [Fact]
    public void CountsOnlyAppsThatHaveTheSwitch()
    {
        static Row App(bool on, bool enabled) => new(Client.Package("Test_test"), "Test", "", null, true,
            new Dictionary<Pane, Cell> { [Pane.Camera] = new(on, false, enabled, false, false, "") }, 0, false, [], [], null);
        Assert.Equal((1, 2), PanelGrid.Count([App(true, true), App(false, true), App(false, false)], Pane.Camera));
        Assert.Equal((0, 0), PanelGrid.Count([App(false, false)], Pane.Camera));
    }
}
