namespace Revoke.Core;

/// <summary>A rectangle in physical pixels.</summary>
public readonly record struct PixelRect(int X, int Y, int Width, int Height)
{
    public int Right => X + Width;
    public int Bottom => Y + Height;
}

/// <summary>Where the panel goes: next to the taskbar, by the tray icon.</summary>
public static class PanelPlacement
{
    public static int Margin(double scale) => (int)(12 * scale);

    /// <summary>The panel's place on screen, always inside the work area. Content that needs
    /// more room than that gets a smaller window, which scrolls.</summary>
    /// <param name="icon">The tray icon, which is outside the work area, on the taskbar's side.</param>
    /// <param name="area">The screen without its taskbar.</param>
    /// <param name="width">The width the content wants, in pixels.</param>
    /// <param name="height">The height the content wants, in pixels.</param>
    public static PixelRect Place(PixelRect icon, PixelRect area, int margin, int width, int height)
    {
        // A screen with no room for the margins goes without them.
        var marginX = area.Width > 4 * margin ? margin : 0;
        var marginY = area.Height > 4 * margin ? margin : 0;
        var w = Math.Min(width, area.Width - 2 * marginX);
        var h = Math.Min(height, area.Height - 2 * marginY);
        var left = area.X + marginX;
        var top = area.Y + marginY;
        // Never less than left and top, because w and h leave room for both margins.
        var right = area.Right - marginX - w;
        var bottom = area.Bottom - marginY - h;
        var centeredY = Math.Clamp(icon.Y + icon.Height / 2 - h / 2, top, bottom);

        if (icon.X >= area.Right) return new(right, centeredY, w, h);
        if (icon.Right <= area.X) return new(left, centeredY, w, h);
        var x = Math.Clamp(icon.X + icon.Width / 2 - w / 2, left, right);
        // Taskbar at the top, or (usually) the bottom.
        return new(x, icon.Bottom <= area.Y ? top : bottom, w, h);
    }
}
