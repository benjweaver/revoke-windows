using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using Xunit;

namespace Revoke.Core.Tests;

[Collection("Processes")]
public class AllowancesTests
{
    [Theory]
    [InlineData(1, 1)]
    [InlineData(60, 1)]
    [InlineData(61, 2)]
    [InlineData(-5, 1)]
    public void RoundsMinutesUpAndNeverSaysNone(int seconds, int expected)
    {
        var now = DateTimeOffset.Now;
        Assert.Equal(expected, Allowances.MinutesLeft(now.AddSeconds(seconds), now));
    }

    [Theory]
    [InlineData(38, "38m")]
    [InlineData(60, "1h")]
    [InlineData(65, "1h05")]
    [InlineData(93, "1h33")]
    [InlineData(240, "4h")]
    public void FitsTheTimeLeftInASwitch(int minutes, string expected) =>
        Assert.Equal(expected, Allowances.Compact(minutes));

    [Fact]
    public void StatusNeverSaysStoppedWhileSomethingIsOnForNow()
    {
        Assert.Equal("A and B are running", Allowances.Status(["A", "B"], ["C"], ["C"]));
        Assert.Equal("C can capture the screen", Allowances.Status([], ["C"], ["A"]));
        Assert.Equal("A has access for now", Allowances.Status([], [], ["A"]));
        Assert.Equal("Watched apps are stopped", Allowances.Status([], [], []));
    }

    [Fact]
    public void AutomaticStopsEndTimedAccessAndLimitTheInternetOnlyWhenAsked()
    {
        Assert.Empty(Model.AlsoRevoked(false, false, limitsInternet: false, internetLimited: false));
        Assert.Equal([Pane.Network, Pane.Internet], Model.AlsoRevoked(true, true, limitsInternet: false, internetLimited: false));
        Assert.Equal([Pane.Internet], Model.AlsoRevoked(false, false, limitsInternet: true, internetLimited: false));
        // Already limited: rebuilding its rules would look its hosts up again for nothing.
        Assert.Empty(Model.AlsoRevoked(false, false, limitsInternet: true, internetLimited: true));
    }

    [Fact]
    public void AvailableTimersMatchesAndLiftingNetworkBehaveAsExpected()
    {
        var cells = new Dictionary<Pane, Cell>
        {
            [Pane.Network] = new(false, false, true, true, false, ""),
            [Pane.Internet] = new(true, false, true, true, false, ""),
        };
        var row = new Row(Client.Cli("cli:codex"), "Codex CLI", "", null, true, cells, 0, false, [], [], null);
        Assert.Equal([Pane.Network], Allowances.AvailableTimers(row, helperRunning: true));
        Assert.Empty(Allowances.AvailableTimers(row, helperRunning: false));

        var now = DateTimeOffset.Now;
        var end = now.AddMinutes(10);
        Assert.True(Allowances.Matches(end, end, now));
        Assert.False(Allowances.Matches(end.AddMinutes(1), end, now));
        Assert.False(Allowances.Matches(now.AddMinutes(-1), now.AddMinutes(-1), now));
        Assert.False(Allowances.Matches(null, end, now));

        var a = Client.Package("A_1");
        var b = Client.Package("B_2");
        var (timed, ongoing) = Allowances.LiftingNetwork([a, b], key => key == a.Key ? 15 : null, helperRunning: true);
        Assert.Equal([(a, 15)], timed);
        Assert.Equal([b], ongoing);
        var (timedNoHelper, ongoingNoHelper) = Allowances.LiftingNetwork([a, b], _ => 15, helperRunning: false);
        Assert.Empty(timedNoHelper);
        Assert.Equal([a, b], ongoingNoHelper);
    }

    [Fact]
    public void SetTimerRejectsStaleDeadlinesAndClearsActiveTimer()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-timer-");
        var (settingsPath, logPath) = (Settings.FilePath, Log.FilePath);
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-timed.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            var client = Client.FromPath(exe);
            var end = DateTimeOffset.Now.AddMinutes(30);
            new Settings
            {
                Added = [client.Key],
                InternetAllowances = new() { [client.Key] = end },
            }.Save();

            var model = new Model(Settings.Load());
            var stale = model.SetTimer(client, Pane.Internet, NetworkDuration.OngoingDuration, replacing: end.AddMinutes(5));
            Assert.True(stale.IsError);
            Assert.True(model.Settings.InternetAllowances.ContainsKey(client.Key));

            var kept = model.SetTimer(client, Pane.Internet, NetworkDuration.OngoingDuration, replacing: end);
            Assert.False(kept.IsError, kept.Text);
            Assert.False(model.Settings.InternetAllowances.ContainsKey(client.Key));
            Assert.False(Settings.Load().InternetAllowances.ContainsKey(client.Key));
        }
        finally
        {
            (Settings.FilePath, Log.FilePath) = (settingsPath, logPath);
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Access that's on for now outlives a restart of Revoke, and a program that
    /// isn't running stays listed with its end time, so there's something to take back.</summary>
    [Fact]
    public void TimedAccessSurvivesARestart()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var (settingsPath, logPath) = (Settings.FilePath, Log.FilePath);
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-allowed.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            var client = Client.FromPath(exe);
            var gone = Client.FromPath(Path.Combine(folder.FullName, "revoke-gone.exe"));
            var end = DateTimeOffset.Now.AddMinutes(30);
            new Settings
            {
                Added = [client.Key],
                InternetAllowances = new() { [client.Key] = end, [gone.Key] = DateTimeOffset.Now.AddMinutes(-1) },
            }.Save();

            var model = new Model(Settings.Load());
            var row = model.RowFor(client);
            Assert.NotNull(row);
            Assert.Equal(end, row.Cells[Pane.Internet].Until);
            Assert.True(row.IsOn(Pane.Internet));
            Assert.Null(row.Cells[Pane.Network].Until);

            // Only the program that's gone has run out, so nothing is revoked.
            Assert.Null(model.EndExpired(Pane.Internet, DateTimeOffset.Now));
            Assert.Equal([client.Key], Settings.Load().InternetAllowances.Keys);
        }
        finally
        {
            (Settings.FilePath, Log.FilePath) = (settingsPath, logPath);
            folder.Delete(recursive: true);
        }
    }

    /// <summary>The panel's own text colors hold 4.5:1: on the strip and pill they sit on, and,
    /// for errors, on the acrylic at the darkest and lightest it's taken to get.</summary>
    [Theory]
    [InlineData("Light", "#D8D8D8", "#FFFFFF")]
    [InlineData("Dark", "#1C1C1C", "#454545")]
    public void PanelColorsAreReadable(string theme, string darkest, string lightest)
    {
        var xaml = File.ReadAllText(Path.Combine(Path.GetDirectoryName(ThisFile())!, "..", "..", "src", "Revoke", "PanelWindow.xaml"));
        var block = Regex.Match(xaml, $"x:Key=\"{theme}\">(.*?)</ResourceDictionary>", RegexOptions.Singleline).Groups[1].Value;
        string ColorOf(string key) => Regex.Match(block, $"x:Key=\"{key}\" Color=\"(#[0-9A-F]{{6}})\"").Groups[1].Value;
        Assert.True(Contrast(ColorOf("ForNowText"), ColorOf("ForNowFill")) >= 4.5);
        Assert.All(new[] { darkest, lightest }, ground => Assert.True(Contrast(ColorOf("PanelError"), ground) >= 4.5, ground));
    }

    static string ThisFile([CallerFilePath] string path = "") => path;

    static double Contrast(string a, string b)
    {
        static double Luminance(string hex)
        {
            double Channel(int at)
            {
                var c = int.Parse(hex.AsSpan(at, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0;
                return c <= 0.04045 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
            }
            return 0.2126 * Channel(1) + 0.7152 * Channel(3) + 0.0722 * Channel(5);
        }
        var (x, y) = (Luminance(a), Luminance(b));
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }
}
