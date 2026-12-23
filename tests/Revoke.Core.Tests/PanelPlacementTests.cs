using Revoke.Core;
using Xunit;

namespace Revoke.Core.Tests;

public class PanelPlacementTests
{
    static readonly PixelRect Area = new(0, 0, 1920, 1032);

    [Fact]
    public void SitsAboveTheIconAndStaysOnScreen()
    {
        var place = PanelPlacement.Place(new(1700, 1040, 24, 32), Area, 12, 876, 600);
        Assert.Equal(new PixelRect(1920 - 12 - 876, 1032 - 12 - 600, 876, 600), place);
    }

    [Fact]
    public void FollowsTheTaskbarToEachSide()
    {
        var area = new PixelRect(48, 0, 1824, 1080);
        Assert.Equal(48 + 12, PanelPlacement.Place(new(8, 900, 32, 32), area, 12, 876, 600).X);
        Assert.Equal(48 + 1824 - 12 - 876, PanelPlacement.Place(new(1880, 900, 32, 32), area, 12, 876, 600).X);
        var below = new PixelRect(0, 48, 1920, 1032);
        Assert.Equal(48 + 12, PanelPlacement.Place(new(1700, 8, 24, 32), below, 12, 876, 600).Y);
    }

    // A panel wider than the screen used to crash Revoke when it opened.
    [Theory]
    [InlineData(1024, 768, 2.0)]
    [InlineData(800, 600, 1.0)]
    [InlineData(1366, 768, 2.0)]
    [InlineData(640, 480, 3.0)]
    [InlineData(40, 30, 3.0)]
    public void FitsAnyScreen(int screenWidth, int screenHeight, double scale)
    {
        var margin = PanelPlacement.Margin(scale);
        var width = (int)Math.Ceiling(PanelGrid.WidthFor((screenWidth - 2 * margin) / scale) * scale);
        foreach (var origin in new[] { 0, -screenWidth })
        {
            var area = new PixelRect(origin, 0, screenWidth, screenHeight);
            PixelRect[] icons =
            [
                new(area.Right - 40, area.Bottom, 24, 32), new(area.Right - 40, -32, 24, 32),
                new(area.Right, 10, 24, 24), new(area.X - 24, 10, 24, 24),
            ];
            foreach (var icon in icons)
            {
                var place = PanelPlacement.Place(icon, area, margin, width, 2000);
                Assert.True(place.Width > 0 && place.Height > 0, $"{place}");
                Assert.True(place.X >= area.X && place.Right <= area.Right, $"{place} outside {area}");
                Assert.True(place.Y >= area.Y && place.Bottom <= area.Bottom, $"{place} outside {area}");
            }
        }
    }
}
