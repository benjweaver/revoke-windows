using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Xaml.Shapes;
using Revoke.Core;
using Windows.Graphics;
using Windows.UI;

namespace Revoke;

/// <summary>The panel above the tray icon: one switch per app and column.</summary>
public sealed partial class PanelWindow : Window
{
    const double ColumnWidth = PanelGrid.ColumnWidth;
    const string RevokeTip = "Switches off every access switch the app has, Links, Service, and Internet included. Running stays as it is.";
    readonly Dictionary<Pane, (CellView Cell, TextBlock Count)> columnCells = [];
    readonly Button revokeWatched;
    readonly TextBlock watchedTitle = new() { TextTrimming = TextTrimming.CharacterEllipsis };
    readonly TextBlock watchedNote = new() { FontSize = 11, TextTrimming = TextTrimming.CharacterEllipsis };
    Grid watchedHeader = null!;

    static readonly (Pane Pane, string Glyph, string Short, string Tip)[] PaneTitles =
    [
        (Pane.Running, "\uE768", "Running", "Running: the app and its helpers"),
        (Pane.Startup, "\uE7E8", "Startup", "Opens when you sign in, as in Task Manager's Startup apps"),
        (Pane.Service, "\uE90F", "Service", "A Windows service the app installed, running or starting with Windows"),
        (Pane.Links, "\uE71B", "Links", "Links and files that open the app, from web pages, documents, and other apps. Off, Revoke asks you first"),
        (Pane.Screen, "\uE7F4", "Screen", "Screen capture (Settings › Privacy & security › Screenshots and apps)"),
        (Pane.Camera, "\uE714", "Camera", "Camera"),
        (Pane.Microphone, "\uE720", "Mic", "Microphone"),
        (Pane.Location, "\uE707", "Location", "Location"),
        (Pane.Network, "\uE968", "Network", "Local network: devices on your network connecting to it, and it connecting to them"),
        (Pane.Internet, "\uE774", "Internet", "Internet: lets the app reach anywhere on the internet. Off, Revoke blocks public TCP and UDP addresses except those resolved for its provider's hosts and hosts added in Settings. DNS and other protocols remain open."),
    ];

    /// <summary>In the order the panel shows them.</summary>
    static readonly (Pane Pane, string Glyph, string Short, string Tip)[] Panes =
        PanelGrid.Columns.Select(pane => PaneTitles.Single(t => t.Pane == pane)).ToArray();

    readonly Controller controller;
    readonly Dictionary<Client, RowView> rows = [];
    readonly Dictionary<(Client, Pane), ForNowView> forNow = [];
    readonly Dictionary<string, BitmapImage> images = [];
    List<(Client, Pane)> forNowOrder = [];
    List<(string ClientKey, string Name, Pane Pane)> allowMenuSignature = [];
    List<string> keyItems = [];
    Activity? announced;
    List<string> order = [];
    TrayIcon.RECT anchor;
    DateTime hiddenAt;
    bool updating;

    internal PanelWindow(Controller controller)
    {
        this.controller = controller;
        InitializeComponent();
        Root.Width = PanelGrid.PreferredWidth;
        revokeWatched = RevokeButton("all watched apps", null);
        BuildGroupTitles();
        BuildColumnTitles();
        BuildWatchedHeader();

        var presenter = OverlappedPresenter.Create();
        presenter.IsMaximizable = false;
        presenter.IsMinimizable = false;
        presenter.IsResizable = false;
        presenter.IsAlwaysOnTop = true;
        presenter.SetBorderAndTitleBar(hasBorder: true, hasTitleBar: false);
        AppWindow.SetPresenter(presenter);
        AppWindow.IsShownInSwitchers = false;

        Activated += (_, e) =>
        {
            if (e.WindowActivationState == WindowActivationState.Deactivated) Hide();
        };
        AppWindow.Closing += (_, e) =>
        {
            // Alt+F4 hides the panel; quitting is in the tray menu and settings.
            e.Cancel = true;
            Hide();
        };
        controller.Changed += Render;
        // Logos have a file for light backgrounds and one for dark; styles take care of the rest.
        Root.ActualThemeChanged += (_, _) => Render(controller.View);
        Render(controller.View);
    }

    public bool IsShown => AppWindow.IsVisible;

    bool OnLight => Root.ActualTheme == ElementTheme.Light;

    /// <summary>A style from the panel's resources, whose theme resources follow light and dark.</summary>
    Style Find(string key) => (Style)Root.Resources[key];

    /// <summary>Shows the panel above the tray icon, or hides it if it's showing. A click on
    /// the icon hides the panel by taking focus away first, so that click doesn't reopen it.</summary>
    internal void Toggle(TrayIcon.RECT iconRect, bool keyboard)
    {
        if (IsShown)
        {
            Hide();
            return;
        }
        Show(iconRect, keyboard);
    }

    /// <summary>Opens the panel for commands that request it regardless of its current state.</summary>
    internal void Show(TrayIcon.RECT iconRect, bool keyboard)
    {
        if (IsShown)
        {
            Activate();
            return;
        }
        if (DateTime.UtcNow - hiddenAt < TimeSpan.FromMilliseconds(300)) return;
        anchor = iconRect;
        Place();
        AppWindow.Show();
        Activate();
        TrayIcon.SetForegroundWindow(Microsoft.UI.Win32Interop.GetWindowFromWindowId(AppWindow.Id));
        // The first control takes focus either way, so Tab and the arrow keys start from it,
        // but its focus ring is for the keyboard: opened with a click, it would sit on the
        // Settings button as if something had been chosen.
        SettingsButton.Focus(keyboard ? FocusState.Keyboard : FocusState.Pointer);
        // Apps may have started or quit since the last tick.
        _ = controller.RefreshAsync();
    }

    void Hide()
    {
        if (!AppWindow.IsVisible) return;
        AppWindow.Hide();
        hiddenAt = DateTime.UtcNow;
    }

    /// <summary>Sizes the panel to its content and puts it next to the taskbar, by the icon.</summary>
    void Place()
    {
        var center = new PointInt32((anchor.left + anchor.right) / 2, (anchor.top + anchor.bottom) / 2);
        var area = DisplayArea.GetFromPoint(center, DisplayAreaFallback.Nearest).WorkArea;
        var scale = DpiAt(center) / 96.0;
        var margin = PanelPlacement.Margin(scale);
        var width = PanelGrid.WidthFor((area.Width - 2 * margin) / scale);
        Root.Width = width;
        Root.Measure(new Windows.Foundation.Size(width, double.PositiveInfinity));
        var place = PanelPlacement.Place(
            new(anchor.left, anchor.top, anchor.right - anchor.left, anchor.bottom - anchor.top),
            new(area.X, area.Y, area.Width, area.Height),
            margin, (int)Math.Ceiling(width * scale), (int)Math.Ceiling(Root.DesiredSize.Height * scale));
        // Windows 11 puts invisible resize borders around a bordered window, so the size
        // asked for is the client area's, and the frame goes around it.
        var frameW = AppWindow.Size.Width - AppWindow.ClientSize.Width;
        var frameH = AppWindow.Size.Height - AppWindow.ClientSize.Height;
        AppWindow.MoveAndResize(new RectInt32(
            place.X - frameW / 2, place.Y - frameH / 2, place.Width + frameW, place.Height + frameH));
    }

    /// <summary>What's wrong with the admin helper, when something is: stopped, out of date,
    /// or missing while an option needs it.</summary>
    static (InfoBarSeverity Severity, string Title, string Message, string Action)? HelperProblem(View view) =>
        (view.HelperInstalled, view.HelperRunning, view.HelperCurrent) switch
        {
            (true, false, _) => (InfoBarSeverity.Error, "The admin helper isn't running",
                "Service and firewall changes ask for admin until it's started"
                    + (view.ServicesStartOnDemand ? ", and an app update can set its service back to starting with Windows." : "."),
                "Start"),
            (true, true, false) => (InfoBarSeverity.Warning, "The admin helper is out of date",
                "A newer one came with this version of Revoke. Changes the old one doesn't know ask for admin.", "Update"),
            (false, _, _) when view.ServicesStartOnDemand => (InfoBarSeverity.Warning, "The admin helper isn't installed",
                "Apps' services keep starting with Windows until it is, and service and firewall changes ask for admin.", "Install"),
            _ => null,
        };

    async void HelperNotice_Click(object sender, RoutedEventArgs e) => await controller.SetHelperAsync(install: true);

    void Render(View view)
    {
        updating = true;
        var snapshot = view.Snapshot;
        Status.Text = snapshot.Status;
        FirewallNotice.IsOpen = !snapshot.CanReadFirewall;
        var helper = HelperProblem(view);
        HelperNotice.IsOpen = helper is not null;
        if (helper is var (severity, title, message, action))
        {
            HelperNotice.Severity = severity;
            HelperNotice.Title = title;
            HelperNotice.Message = message;
            HelperNoticeButton.Content = action;
            HelperNoticeButton.IsEnabled = !view.Busy;
        }
        RevokeAll.IsEnabled = EndAll.IsEnabled = !view.Busy;
        Spinner.IsActive = view.Busy;
        Activity.Text = view.Activity is { Text.Length: > 0 } a ? $"{a.At:t} · {a.Text}" : "";
        Activity.Style = Find(view.Activity?.IsError == true ? "ActivityError" : "Activity");
        SetTip(Activity, Activity.Text);
        // Only the color says a line is an error, so a screen reader hears it in words.
        AutomationProperties.SetName(Activity, view.Activity?.IsError == true ? $"Failed: {Activity.Text}" : Activity.Text);
        Announce(view.Activity);
        Footnote.Visibility = view.HelperInstalled ? Visibility.Collapsed : Visibility.Visible;
        RenderAllowTemporarily(snapshot, view.Busy, view.HelperRunning);
        RenderForNow(snapshot, view.Busy, view.HelperRunning);

        // Sections and rows, rebuilt only when the set or order changes, so a switch with
        // keyboard focus keeps it across the updates every couple of seconds.
        var newOrder = new List<string> { "#watched" };
        newOrder.AddRange(snapshot.Watched.Select(r => r.Client.Key));
        if (snapshot.Watched.Count == 0) newOrder.Add("#none");
        if (snapshot.Others.Count > 0)
        {
            newOrder.Add("#others");
            newOrder.AddRange(snapshot.Others.Select(r => r.Client.Key));
        }
        foreach (var row in snapshot.AllRows)
        {
            if (!rows.TryGetValue(row.Client, out var rowView)) rows[row.Client] = rowView = new RowView(this, row.Client);
            rowView.Update(row, view.Busy, !view.HelperInstalled, view.HelperRunning);
        }
        foreach (var gone in rows.Keys.Where(c => !snapshot.AllRows.Any(r => r.Client == c)).ToList()) rows.Remove(gone);
        if (!newOrder.SequenceEqual(order))
        {
            order = newOrder;
            List.Children.Clear();
            foreach (var key in order)
            {
                List.Children.Add(key switch
                {
                    "#watched" => watchedHeader,
                    "#others" => SectionTitle("Other apps that can capture the screen",
                        "Apps you don't watch that Windows lets capture the screen. Revoke lists them but never revokes them by itself. Right-click one to watch it or hide it."),
                    "#none" => new TextBlock
                    {
                        Text = "No watched apps are installed or running.",
                        Margin = new Thickness(8, 4, 8, 4),
                        Style = Find("SecondaryText"),
                    },
                    _ => rows[Client.FromKey(key)!].Root,
                });
            }
        }
        var any = snapshot.Watched.Count > 0;
        watchedTitle.Text = any ? "All watched apps" : "Watched";
        watchedNote.Text = snapshot.Watched.Count == 1 ? "Switches act on the one app" : $"Switches act on all {snapshot.Watched.Count}";
        watchedNote.Visibility = any ? Visibility.Visible : Visibility.Collapsed;
        foreach (var (pane, (cell, countText)) in columnCells)
        {
            var (on, total) = PanelGrid.Count(snapshot.Watched, pane);
            var mixed = on > 0 && on < total;
            cell.Root.Visibility = any ? Visibility.Visible : Visibility.Collapsed;
            cell.Update(new Cell(on > 0, false, total > 0, false, false,
                total == 0 ? $"{Model.Title(pane)} doesn't apply to any watched app."
                : pane == Pane.Running ? "Stop all watched apps. When none are running, clicking does nothing."
                : $"Switch {Model.Title(pane).ToLowerInvariant()} for all watched apps."
                    + (Model.CapabilityOf(pane) is null ? "" : " Switching it on opens Windows Settings.")),
                "all watched apps", view.Busy, false, mixed ? $"On for {on} of {total} apps" : null);
            countText.Text = mixed ? $"{on} of {total}" : "";
        }
        UpdateRevoke(revokeWatched, snapshot.Watched.Any(PanelGrid.HasAccess), "all watched apps", view.Busy);
        revokeWatched.Visibility = any ? Visibility.Visible : Visibility.Collapsed;
        RenderKey(snapshot);
        updating = false;
        if (IsShown) Place();
    }

    TextBlock SectionTitle(string text, string? tip = null)
    {
        var title = new TextBlock
        {
            Text = text,
            Margin = new Thickness(8, 8, 8, 4),
            Style = Find("SectionTitle"),
        };
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level2);
        SetTip(title, tip);
        return title;
    }

    /// <summary>Says the last thing Revoke did through a screen reader: the panel shows it in
    /// a line at the bottom, far from the switch that was pressed.</summary>
    void Announce(Activity? activity)
    {
        if (activity == announced) return;
        announced = activity;
        if (!IsShown || activity is not { Text.Length: > 0 }) return;
        FrameworkElementAutomationPeer.CreatePeerForElement(Activity)?.RaiseNotificationEvent(
            AutomationNotificationKind.ActionCompleted,
            activity.IsError ? AutomationNotificationProcessing.ImportantMostRecent : AutomationNotificationProcessing.MostRecent,
            activity.IsError ? $"Failed: {activity.Text}" : activity.Text, "RevokeActivity");
    }

    /// <summary>Header menu to start a network timer without waiting for an app to ask.</summary>
    void RenderAllowTemporarily(Snapshot snapshot, bool busy, bool helperRunning)
    {
        var entries = snapshot.AllRows
            .SelectMany(row => Allowances.AvailableTimers(row, helperRunning).Select(pane => (Row: row, Pane: pane)))
            .OrderBy(item => item.Row.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(item => item.Pane)
            .ToList();
        AllowTemporarilyButton.Visibility = entries.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        AllowTemporarilyButton.IsEnabled = !busy && helperRunning;
        var signature = entries.Select(item => (item.Row.Client.Key, item.Row.Name, item.Pane)).ToList();
        if (signature.SequenceEqual(allowMenuSignature)) return;
        allowMenuSignature = signature;
        AllowTemporarilyMenu.Items.Clear();
        foreach (var (row, pane) in entries)
        {
            var submenu = new MenuFlyoutSubItem { Text = $"{row.Name} · {Model.Title(pane)}" };
            foreach (var minutes in Settings.TimerChoices)
            {
                var item = new MenuFlyoutItem { Text = Settings.Describe(minutes) };
                var target = row.Client;
                var targetPane = pane;
                var duration = minutes;
                item.Click += async (_, _) => await controller.SetTimerAsync(target, targetPane, new NetworkDuration.Timed(duration));
                submenu.Items.Add(item);
            }
            AllowTemporarilyMenu.Items.Add(submenu);
        }
    }

    /// <summary>Everything that's on only for now, soonest to end first.</summary>
    void RenderForNow(Snapshot snapshot, bool busy, bool helperRunning)
    {
        var now = DateTimeOffset.Now;
        var items = snapshot.AllRows
            .SelectMany(row => row.Cells.Where(c => c.Value.Until > now).Select(c => (Row: row, Pane: c.Key, Until: c.Value.Until!.Value)))
            .OrderBy(i => i.Until).ThenBy(i => i.Row.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(i => i.Pane)
            .ToList();
        foreach (var item in items)
        {
            var key = (item.Row.Client, item.Pane);
            if (!forNow.TryGetValue(key, out var view)) forNow[key] = view = new ForNowView(this, item.Row.Client, item.Pane);
            view.Update(item.Row, item.Until, now, busy, helperRunning);
        }
        var order = items.Select(i => (i.Row.Client, i.Pane)).ToList();
        foreach (var gone in forNow.Keys.Except(order).ToList()) forNow.Remove(gone);
        // Rebuilt only when the set changes, so End now keeps the keyboard's focus.
        if (!order.SequenceEqual(forNowOrder))
        {
            forNowOrder = order;
            ForNowList.Children.Clear();
            foreach (var key in order) ForNowList.Children.Add(forNow[key].Root);
        }
        ForNow.Visibility = order.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>What the shapes in the grid mean, beyond a switch that's on or off.</summary>
    void RenderKey(Snapshot snapshot)
    {
        var cells = snapshot.AllRows.SelectMany(r => r.Cells.Values).ToList();
        var items = new List<string>();
        if (cells.Any(c => c.Until is not null)) items.Add("On for now");
        if (Panes.Any(p => PanelGrid.Count(snapshot.Watched, p.Pane) is var (on, total) && on > 0 && on < total)) items.Add("On for some");
        if (cells.Any(c => c.InUse)) items.Add("In use now");
        if (cells.Any(c => c.Active == true)) items.Add("Service running");
        if (cells.Any(c => c.Active == false)) items.Add("Service stopped");
        if (cells.Any(c => c.Caution)) items.Add("Kept stopped");
        if (cells.Any(c => c.Stale)) items.Add("Block incomplete");
        if (cells.Any(c => !c.Enabled)) items.Add("Doesn't apply");
        if (items.SequenceEqual(keyItems)) return;
        keyItems = items;
        Key.Children.Clear();
        foreach (var item in items)
        {
            FrameworkElement sample = item switch
            {
                "On for now" => TimedPill("38m"),
                "On for some" => MixedPill(),
                "In use now" => InUseDot(),
                "Service running" => new Ellipse { Width = 8, Height = 8, Fill = RunningFill() },
                "Service stopped" => new Ellipse { Width = 8, Height = 8, StrokeThickness = 1.5, Style = Find("StoppedRing") },
                "Doesn't apply" => new TextBlock { Text = "–", Style = Find("SecondaryText") },
                _ => new FontIcon { Glyph = "\uE7BA", FontSize = 11, Style = Find("Caution") },
            };
            sample.VerticalAlignment = VerticalAlignment.Center;
            var entry = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 5 };
            entry.Children.Add(sample);
            entry.Children.Add(new TextBlock { Text = item, FontSize = 11, VerticalAlignment = VerticalAlignment.Center, Style = Find("SecondaryText") });
            Raw(entry);
            Key.Children.Add(entry);
        }
        Key.Visibility = items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Leaves an element, and what's in it, out of what a screen reader stops on.</summary>
    static void Raw(DependencyObject element)
    {
        AutomationProperties.SetAccessibilityView(element, AccessibilityView.Raw);
        if (element is Panel panel) foreach (var child in panel.Children) Raw(child);
        if (element is Border { Child: { } inner }) Raw(inner);
    }

    static SolidColorBrush RunningFill() => new(Color.FromArgb(255, 0x16, 0xC6, 0x0C));

    static Ellipse InUseDot() => new() { Width = 8, Height = 8, Fill = new SolidColorBrush(Color.FromArgb(255, 0xE8, 0x11, 0x23)) };

    /// <summary>On for now: a clock and the time left, drawn over a switch.</summary>
    Border TimedPill(string left)
    {
        var content = new StackPanel
        {
            Orientation = Orientation.Horizontal, Spacing = 2,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
        content.Children.Add(new FontIcon { Glyph = "\uE823", FontSize = 9, Style = Find("ForNowIcon") });
        content.Children.Add(new TextBlock { Text = left, FontSize = 10, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, Style = Find("ForNowLabel") });
        return new Border
        {
            Width = 48, Height = 22, CornerRadius = new CornerRadius(11), Style = Find("ForNowPill"), Child = content,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
    }

    /// <summary>On for some of the apps a switch covers: the knob sits in the middle.</summary>
    static Border MixedPill()
    {
        var knob = new Grid { Width = 14, Height = 14, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        knob.Children.Add(new Ellipse { Fill = new SolidColorBrush(Colors.White) });
        knob.Children.Add(new Rectangle { Width = 7, Height = 2, Fill = new SolidColorBrush(Color.FromArgb(255, 0x40, 0x40, 0x40)) });
        return new Border
        {
            Width = 40, Height = 20, CornerRadius = new CornerRadius(10), Child = knob,
            Background = new SolidColorBrush(Color.FromArgb(255, 0xF7, 0x63, 0x0C)),
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
    }

    /// <summary>A button, not a switch, since it only ever takes access away.</summary>
    Button RevokeButton(string appName, Client? client)
    {
        var button = new Button
        {
            Content = "Revoke", FontSize = 11, Padding = new Thickness(4, 3, 4, 4), MinWidth = 0,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
        AutomationProperties.SetName(button, $"Revoke all access for {appName}");
        button.Click += (_, _) => RevokeAccess(client);
        Grid.SetColumn(button, PanelGrid.ColumnCount);
        return button;
    }

    /// <summary>With nothing to take away the button isn't drawn, so the column is empty
    /// except where there's something to do. It keeps its place and its name.</summary>
    static void UpdateRevoke(Button button, bool hasAccess, string appName, bool busy)
    {
        button.IsEnabled = hasAccess && !busy;
        button.Opacity = hasAccess ? 1 : 0;
        AutomationProperties.SetName(button, $"Revoke all access for {appName}");
        var help = hasAccess ? $"Switches off every access switch for {appName}, Links, Service, and Internet included. Running stays as it is."
            : $"All access is off for {appName}.";
        SetTip(button, help);
        AutomationProperties.SetHelpText(button, help);
    }

    async void RevokeAccess(Client? client)
    {
        var targets = (client is null ? controller.View.Snapshot.Watched
            : controller.View.Snapshot.AllRows.Where(r => r.Client == client)).ToList();
        if (targets.Count == 0 || !await ConfirmStoppingServices(targets)) return;
        await controller.ActAsync(m => m.Revoke(targets.Select(r => r.Client).ToList(), PanelGrid.AccessPanes, null, allowAdmin: true));
    }

    /// <summary>Which columns behave alike, named above them.</summary>
    void BuildGroupTitles()
    {
        GroupTitles.BorderThickness = new Thickness(1, 0, 1, 0);
        AddColumns(GroupTitles);
        var column = 1;
        foreach (var group in PanelGrid.Groups)
        {
            if (group.Title.Length > 0)
            {
                var text = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
                text.Children.Add(new TextBlock { Text = group.Title, FontSize = 12, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Bottom });
                text.Children.Add(new TextBlock { Text = group.Note, FontSize = 11, VerticalAlignment = VerticalAlignment.Bottom, Style = Find("SecondaryText") });
                // One heading per group, for a screen reader's jump between headings.
                Raw(text);
                var title = new GroupPanel { Margin = new Thickness(4, 0, 4, 0), RowSpacing = 4 };
                title.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                title.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                title.Children.Add(text);
                var line = new Border { Style = Find("GroupLine") };
                Grid.SetRow(line, 1);
                title.Children.Add(line);
                AutomationProperties.SetName(title, $"{group.Title}: {group.Note}");
                AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level2);
                SetTip(title, group.Tip);
                Grid.SetColumn(title, column);
                Grid.SetColumnSpan(title, group.Panes.Count);
                GroupTitles.Children.Add(title);
            }
            column += group.Panes.Count;
        }
    }

    void BuildColumnTitles()
    {
        Columns.BorderThickness = new Thickness(1, 0, 1, 0);
        AddColumns(Columns);
        for (var i = 0; i < Panes.Length; i++)
        {
            var (_, glyph, label, tip) = Panes[i];
            var stack = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, Spacing = 2 };
            stack.Children.Add(new FontIcon { Glyph = glyph, FontSize = 14 });
            stack.Children.Add(new TextBlock { Text = label, FontSize = 11, HorizontalAlignment = HorizontalAlignment.Center });
            ToolTipService.SetToolTip(stack, tip);
            Grid.SetColumn(stack, i + 1);
            stack.Opacity = 0.7;
            Columns.Children.Add(stack);
        }
        var revokeTitle = new StackPanel { HorizontalAlignment = HorizontalAlignment.Center, Spacing = 2, Opacity = 0.7 };
        revokeTitle.Children.Add(new FontIcon { Glyph = "\uE7A7", FontSize = 14 });
        revokeTitle.Children.Add(new TextBlock { Text = "Revoke", FontSize = 11 });
        SetTip(revokeTitle, RevokeTip);
        Grid.SetColumn(revokeTitle, PanelGrid.ColumnCount);
        Columns.Children.Add(revokeTitle);
    }

    void BuildWatchedHeader()
    {
        // Match row borders and padding so every switch shares the same center.
        watchedHeader = new GroupPanel
        {
            Padding = new Thickness(8, 6, 8, 2), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(4),
            Style = Find("WatchedRow"),
        };
        AutomationProperties.SetName(watchedHeader, "All watched apps");
        AddColumns(watchedHeader);
        var app = new Grid { ColumnSpacing = 10, VerticalAlignment = VerticalAlignment.Center };
        app.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
        app.ColumnDefinitions.Add(new ColumnDefinition());
        var stack = new FontIcon { Glyph = "\uE81E", FontSize = 18, Style = Find("SecondaryIcon") };
        Raw(stack);
        app.Children.Add(stack);
        var text = new StackPanel();
        watchedTitle.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
        watchedNote.Style = Find("SecondaryText");
        text.Children.Add(watchedTitle);
        text.Children.Add(watchedNote);
        Grid.SetColumn(text, 1);
        app.Children.Add(text);
        SetTip(app, "Apps Revoke looks after: Revoke all watched and the automatic options cover them. Right-click one to stop watching it, or choose in Settings.");
        watchedHeader.Children.Add(app);
        for (var i = 0; i < Panes.Length; i++)
        {
            var pane = Panes[i].Pane;
            var cell = new CellView(this, Model.Title(pane));
            cell.Switch.Toggled += (_, _) => ColumnToggled(pane, cell.Switch);
            // Under a switch that's on for some apps and off for others, for how many.
            var count = new TextBlock { FontSize = 11, HorizontalAlignment = HorizontalAlignment.Center, Style = Find("SecondaryText") };
            Raw(count);
            var column = new StackPanel();
            column.Children.Add(cell.Root);
            column.Children.Add(count);
            Grid.SetColumn(column, i + 1);
            watchedHeader.Children.Add(column);
            columnCells[pane] = (cell, count);
        }
        revokeWatched.VerticalAlignment = VerticalAlignment.Top;
        revokeWatched.Margin = new Thickness(0, 4, 0, 0);
        watchedHeader.Children.Add(revokeWatched);
    }

    async void ColumnToggled(Pane pane, ToggleSwitch toggle)
    {
        if (updating) return;
        var on = toggle.IsOn;
        if (on && pane == Pane.Running)
        {
            updating = true;
            toggle.IsOn = false;
            updating = false;
            return;
        }
        var targets = controller.View.Snapshot.Watched;
        if (!on && pane == Pane.Service && !await ConfirmStoppingServices(targets))
        {
            Render(controller.View);
            return;
        }
        await controller.ActAsync(m =>
        {
            if (!on) return m.Revoke(targets.Select(r => r.Client).ToList(), [pane], null, allowAdmin: true);
            // Open a privacy settings page once, even for several watched apps.
            var eligible = targets.Where(r => r.Cells.TryGetValue(pane, out var c) && c.Enabled
                && (pane is not (Pane.Network or Pane.Internet) || !c.On)).ToList();
            if (eligible.Count == 0) return Revoke.Core.Activity.Now($"Nothing to switch on for {Model.Title(pane).ToLowerInvariant()}");
            if (Model.CapabilityOf(pane) is not null) eligible = eligible.Take(1).ToList();
            var results = eligible.Select(row => m.Set(row.Client, pane, true)).ToList();
            return Revoke.Core.Activity.Now(string.Join("; ", results.Select(r => r.Text)), results.Any(r => r.IsError));
        });
    }

    static void AddColumns(Grid grid)
    {
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        for (var i = 0; i < PanelGrid.ColumnCount; i++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ColumnWidth) });
    }

    ImageSource? Image(string? path)
    {
        if (path is null) return null;
        if (!images.TryGetValue(path, out var image))
        {
            images[path] = image = new BitmapImage(new Uri(path)) { DecodePixelWidth = 48 };
        }
        return image;
    }

    async void Switch_Toggled(Client client, Pane pane, ToggleSwitch toggle)
    {
        if (updating) return;
        var on = toggle.IsOn;
        if (pane == Pane.Service && !on
            && !await ConfirmStoppingServices(controller.View.Snapshot.AllRows.Where(r => r.Client == client)))
        {
            updating = true;
            toggle.IsOn = true;
            updating = false;
            return;
        }
        await controller.ActAsync(m => m.Set(client, pane, on));
    }

    /// <summary>
    /// Sets an element's tooltip, keeping the same tooltip while the text is the same. The
    /// panel refreshes every couple of seconds, and replacing a tooltip closes it, so a new
    /// one each time closed tooltips before they could be read.
    /// </summary>
    static void SetTip(FrameworkElement element, string? text)
    {
        var current = ToolTipService.GetToolTip(element);
        if (string.IsNullOrEmpty(text))
        {
            if (current is not null) ToolTipService.SetToolTip(element, null);
        }
        else if (current is ToolTip tip)
        {
            if (!Equals(tip.Content, text)) tip.Content = text;
        }
        else
        {
            ToolTipService.SetToolTip(element, new ToolTip { Content = text });
        }
    }

    async void RevokeAll_Click(object sender, RoutedEventArgs e)
    {
        if (!await ConfirmStoppingServices(controller.View.Snapshot.Watched)) return;
        await controller.ActAsync(m => m.RevokeAll());
    }

    async void EndAll_Click(object sender, RoutedEventArgs e) => await controller.ActAsync(m => m.EndAll());

    /// <summary>
    /// Stopping a service an app installed can break the app: Claude's Cowork features need
    /// CoworkVMService, for one. So the first time, and until "Don't ask again", this says
    /// which services and apps, and asks.
    /// </summary>
    async Task<bool> ConfirmStoppingServices(IEnumerable<Row> rows)
    {
        if (!controller.View.AskBeforeStoppingServices) return true;
        var affected = rows.Where(r => r.IsOn(Pane.Service) && r.Services.Count > 0).ToList();
        if (affected.Count == 0) return true;

        var services = affected.SelectMany(r => r.Services.Select(s => (Service: s, App: r.Name))).ToList();
        var content = new StackPanel { Spacing = 12, MaxWidth = 440 };
        content.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Text = services.Count == 1
                ? $"{services[0].App} installed {services[0].Service} to run in the background. While it's off, Revoke keeps it stopped, so features of {services[0].App} that need it won't work, and {services[0].App} may show errors, until you switch it back on in Revoke."
                : "These apps installed services that run in the background. While they're off, Revoke keeps them stopped, so features that need them won't work, and the apps may show errors, until you switch them back on in Revoke.",
        });
        if (services.Count > 1)
        {
            content.Children.Add(new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = string.Join("\n", services.Select(s => $"• {s.Service} ({s.App})")),
            });
        }
        var dontAsk = new CheckBox { Content = "Don't ask again" };
        content.Children.Add(dontAsk);

        var dialog = new ContentDialog
        {
            XamlRoot = Root.XamlRoot,
            Title = services.Count == 1 ? $"Stop {services[0].Service}?" : "Stop these services?",
            Content = content,
            PrimaryButtonText = services.Count == 1 ? "Stop it" : "Stop them",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close,
        };
        var confirmed = await dialog.ShowAsync() == ContentDialogResult.Primary;
        if (confirmed && dontAsk.IsChecked == true)
        {
            await controller.ChangeSettingsAsync(settings => settings.AskBeforeStoppingServices = false);
        }
        return confirmed;
    }

    void Settings_Click(object sender, RoutedEventArgs e)
    {
        Hide();
        App.Current.ShowSettings();
    }

    void OpenProfile(Client client)
    {
        Hide();
        App.Current.ShowSettings(client);
    }

    void Root_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Escape) Hide();
    }

    /// <summary>One app's row, kept across updates.</summary>
    sealed class RowView
    {
        public Grid Root { get; } = new GroupPanel { Padding = new Thickness(8, 6, 8, 6), CornerRadius = new CornerRadius(4), BorderThickness = new Thickness(1) };
        readonly Image icon = new() { Width = 24, Height = 24 };
        readonly Border glyph = new() { Width = 24, Height = 24, CornerRadius = new CornerRadius(4) };
        readonly TextBlock letter = new() { HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, FontSize = 12 };
        readonly TextBlock name = new() { TextTrimming = TextTrimming.CharacterEllipsis };
        readonly TextBlock detail = new() { FontSize = 11, TextTrimming = TextTrimming.CharacterEllipsis };
        readonly MenuFlyoutSubItem allowLocalSubmenu = new() { Text = "Allow local network temporarily", Icon = new FontIcon { Glyph = "\uE823" } };
        readonly MenuFlyoutSubItem allowInternetSubmenu = new() { Text = "Allow internet temporarily", Icon = new FontIcon { Glyph = "\uE823" } };
        readonly MenuFlyoutItem profileItem = new() { Text = "Permission profile…", Icon = new FontIcon { Glyph = "\uE713" } };
        readonly MenuFlyoutSubItem reviewSubmenu = new() { Text = "Review in Settings", Icon = new FontIcon { Glyph = "\uE770" } };
        readonly MenuFlyoutSeparator menuSeparator = new();
        // Like Task Manager's: for an app, or a helper it left behind, running with no window to close.
        readonly MenuFlyoutItem endTask = new() { Text = "End task", Icon = new FontIcon { Glyph = "\uE71A" } };
        readonly Dictionary<Pane, CellView> cells = [];
        readonly Button revoke;
        readonly PanelWindow panel;
        readonly MenuFlyoutItem watch = new() { Text = "Watch", Icon = new FontIcon { Glyph = "\uE7B3" } };
        readonly MenuFlyoutItem hide = new() { Text = "Hide from this list", Icon = new FontIcon { Glyph = "\uED1A" } };
        readonly MenuFlyoutItem unwatch = new() { Text = "Stop watching", Icon = new FontIcon { Glyph = "\uED1A" } };

        public RowView(PanelWindow panel, Client client)
        {
            this.panel = panel;
            revoke = panel.RevokeButton("", client);
            Root.Style = panel.Find("RowCard");
            detail.Style = panel.Find("SecondaryText");
            glyph.Style = panel.Find("RowGlyph");
            glyph.Child = letter;
            AddColumns(Root);

            // A grid, so a long name is cut short with an ellipsis rather than by the switches.
            var app = new Grid { ColumnSpacing = 10, VerticalAlignment = VerticalAlignment.Center };
            app.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            app.ColumnDefinitions.Add(new ColumnDefinition());
            var icons = new Grid();
            icons.Children.Add(glyph);
            icons.Children.Add(icon);
            // The name beside it says the same.
            Raw(icons);
            app.Children.Add(icons);
            var text = new StackPanel();
            text.Children.Add(name);
            text.Children.Add(detail);
            Grid.SetColumn(text, 1);
            app.Children.Add(text);
            ToolTipService.SetToolTip(app, client.Key);
            Root.Children.Add(app);

            PopulateTimerMenu(allowLocalSubmenu, client, Pane.Network);
            PopulateTimerMenu(allowInternetSubmenu, client, Pane.Internet);
            profileItem.Click += (_, _) => panel.OpenProfile(client);
            foreach (var pane in new[] { Pane.Screen, Pane.Camera, Pane.Microphone, Pane.Location })
            {
                var reviewPane = pane;
                var item = new MenuFlyoutItem { Text = $"{Model.Title(pane)}…" };
                item.Click += async (_, _) => await panel.controller.OpenPrivacySettingsAsync(reviewPane, name.Text);
                reviewSubmenu.Items.Add(item);
            }
            // Right-click: watch an app, stop watching it, or hide one from the other apps.
            watch.Click += async (_, _) => await panel.controller.SetWatchedAsync(client, true);
            hide.Click += async (_, _) => await panel.controller.SetHiddenAsync(client, true);
            unwatch.Click += async (_, _) => await panel.controller.SetWatchedAsync(client, false);
            // What switching Running off does: the app, everything it started, and its service.
            endTask.Click += async (_, _) => await panel.controller.ActAsync(m => m.Set(client, Pane.Running, false));
            var menu = new MenuFlyout();
            menu.Items.Add(allowLocalSubmenu);
            menu.Items.Add(allowInternetSubmenu);
            menu.Items.Add(profileItem);
            menu.Items.Add(reviewSubmenu);
            menu.Items.Add(menuSeparator);
            menu.Items.Add(endTask);
            menu.Items.Add(watch);
            menu.Items.Add(hide);
            menu.Items.Add(unwatch);
            Root.ContextFlyout = menu;

            for (var i = 0; i < Panes.Length; i++)
            {
                var pane = Panes[i].Pane;
                // Named for its column ("Running for Claude"); the explanation is the help text.
                var cell = new CellView(panel, Model.Title(pane));
                cell.Switch.Toggled += (_, _) => panel.Switch_Toggled(client, pane, cell.Switch);
                Grid.SetColumn(cell.Root, i + 1);
                Root.Children.Add(cell.Root);
                cells[pane] = cell;
            }
            Root.Children.Add(revoke);
        }

        void PopulateTimerMenu(MenuFlyoutSubItem submenu, Client client, Pane pane)
        {
            foreach (var minutes in Settings.TimerChoices)
            {
                var item = new MenuFlyoutItem { Text = Settings.Describe(minutes) };
                var duration = minutes;
                item.Click += async (_, _) => await panel.controller.SetTimerAsync(client, pane, new NetworkDuration.Timed(duration));
                submenu.Items.Add(item);
            }
        }

        public void Update(Row row, bool busy, bool askForAdmin, bool helperRunning)
        {
            name.Text = row.Name;
            AutomationProperties.SetName(Root, row.Name);
            var available = Allowances.AvailableTimers(row, helperRunning);
            allowLocalSubmenu.Visibility = available.Contains(Pane.Network) ? Visibility.Visible : Visibility.Collapsed;
            allowInternetSubmenu.Visibility = available.Contains(Pane.Internet) ? Visibility.Visible : Visibility.Collapsed;
            allowLocalSubmenu.IsEnabled = allowInternetSubmenu.IsEnabled = !busy;
            reviewSubmenu.Visibility = row.Client.Kind == ClientKind.Package ? Visibility.Visible : Visibility.Collapsed;
            menuSeparator.Visibility = Visibility.Visible;
            watch.Visibility = hide.Visibility = row.Watched ? Visibility.Collapsed : Visibility.Visible;
            unwatch.Visibility = row.Watched ? Visibility.Visible : Visibility.Collapsed;
            letter.Text = row.Name[..1].ToUpperInvariant();
            icon.Source = panel.Image(row.Icon?.For(panel.OnLight));
            glyph.Visibility = row.Icon is null ? Visibility.Visible : Visibility.Collapsed;
            detail.Text = Detail(row);
            endTask.Visibility = row.IsOn(Pane.Running) ? Visibility.Visible : Visibility.Collapsed;
            endTask.IsEnabled = !busy;
            SetTip(detail, row.Helpers.Count > 0 ? "Helpers: " + Model.List(row.Helpers) : null);
            foreach (var (pane, cell) in cells) cell.Update(row.Cells[pane], row.Name, busy, askForAdmin);
            UpdateRevoke(revoke, PanelGrid.HasAccess(row), row.Name, busy);
        }

        /// <summary>What the app is, when its name doesn't say, then how it's running.</summary>
        static string Detail(Row row) => row.Role is { } role ? $"{role} · {Status(row)}" : Status(row);

        static string Status(Row row)
        {
            if (row.Deadline is { } deadline) return $"Stops at {deadline:t}";
            if (!row.IsOn(Pane.Running)) return "Not running";
            var parts = new List<string>();
            if (row.Processes > 0)
            {
                // Desktop tools like Claude Code run in a terminal and never have a window of their own.
                parts.Add(row.HasWindow ? "Open" : row.Client.Kind == ClientKind.Package ? "Running in the background" : "Running");
            }
            if (row.Helpers.Count > 0) parts.Add(row.Helpers.Count == 1 ? row.Helpers[0] : $"{row.Helpers.Count} helpers");
            if (row.RunningServices > 0) parts.Add(parts.Count == 0 ? "Service running" : "service");
            if (row.Cells[Pane.Service].Caution) parts.Add("service kept off");
            return parts.Count > 0 ? string.Join(" + ", parts) : "Running";
        }
    }

    /// <summary>A grid that a screen reader sees as a group with a name, so it says whose
    /// switches these are on the way in and can step over an app in one move.</summary>
    sealed partial class GroupPanel : Grid
    {
        protected override AutomationPeer OnCreateAutomationPeer() => new Peer(this);

        sealed partial class Peer(GroupPanel owner) : FrameworkElementAutomationPeer(owner)
        {
            protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Group;
        }
    }

    /// <summary>One line of the strip at the top: access that's on for now, and End now.</summary>
    sealed class ForNowView
    {
        public Grid Root { get; } = new GroupPanel { Padding = new Thickness(8, 6, 8, 6), ColumnSpacing = 10, CornerRadius = new CornerRadius(4) };
        readonly PanelWindow panel;
        readonly Pane pane;
        readonly Image icon = new() { Width = 24, Height = 24 };
        readonly TextBlock name = new() { TextTrimming = TextTrimming.CharacterEllipsis };
        readonly TextBlock detail = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap };
        readonly Button changeTime = new() { Content = "Change time", VerticalAlignment = VerticalAlignment.Center };
        readonly Button keepOn = new() { Content = "Keep on", VerticalAlignment = VerticalAlignment.Center };
        readonly Button end = new() { Content = "End now", VerticalAlignment = VerticalAlignment.Center };
        DateTimeOffset currentUntil;

        public ForNowView(PanelWindow panel, Client client, Pane pane)
        {
            this.panel = panel;
            this.pane = pane;
            Root.Style = panel.Find("ForNowStrip");
            Root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            Root.ColumnDefinitions.Add(new ColumnDefinition());
            Root.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var clock = new FontIcon { Glyph = "\uE823", FontSize = 18, Style = panel.Find("ForNowIcon") };
            var icons = new Grid();
            icons.Children.Add(clock);
            icons.Children.Add(icon);
            Raw(icons);
            Root.Children.Add(icons);
            icon.ImageOpened += (_, _) => clock.Visibility = Visibility.Collapsed;
            name.Style = detail.Style = panel.Find("ForNowLabel");
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(name);
            text.Children.Add(detail);
            Grid.SetColumn(text, 1);
            Root.Children.Add(text);

            var changeMenu = new MenuFlyout();
            foreach (var minutes in Settings.TimerChoices)
            {
                var item = new MenuFlyoutItem { Text = $"{Settings.Describe(minutes)} from now" };
                var duration = minutes;
                item.Click += async (_, _) => await panel.controller.SetTimerAsync(client, pane, new NetworkDuration.Timed(duration), replacing: currentUntil);
                changeMenu.Items.Add(item);
            }
            changeTime.Flyout = changeMenu;
            keepOn.Click += async (_, _) => await panel.controller.SetTimerAsync(client, pane, NetworkDuration.OngoingDuration, replacing: currentUntil);
            end.Click += async (_, _) => await panel.controller.ActAsync(m => m.Set(client, pane, false));

            var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
            actions.Children.Add(changeTime);
            actions.Children.Add(keepOn);
            actions.Children.Add(end);
            Grid.SetColumn(actions, 2);
            Root.Children.Add(actions);
        }

        public void Update(Row row, DateTimeOffset until, DateTimeOffset now, bool busy, bool helperRunning)
        {
            currentUntil = until;
            var what = Model.Title(pane);
            var left = Settings.Describe(Allowances.MinutesLeft(until, now));
            var then = pane == Pane.Network ? "blocks it from your local network again" : "limits its internet again";
            name.Text = $"{row.Name} · {what}";
            detail.Text = $"Until {until:t} · {left} left. Then Revoke {then}.";
            icon.Source = panel.Image(row.Icon?.For(panel.OnLight));
            changeTime.IsEnabled = !busy && helperRunning;
            keepOn.IsEnabled = !busy;
            end.IsEnabled = !busy;
            AutomationProperties.SetName(Root, $"{row.Name}, {what}, on for now");
            AutomationProperties.SetName(changeTime, $"Change time for {row.Name}'s {what.ToLowerInvariant()}");
            AutomationProperties.SetName(keepOn, $"Keep {what.ToLowerInvariant()} on for {row.Name} without a timer");
            AutomationProperties.SetName(end, $"End {what.ToLowerInvariant()} for {row.Name} now");
            SetTip(changeTime, "Set a new duration from now. You can shorten or extend this timer without switching access off.");
            SetTip(keepOn, "Removes this timer without interrupting access. Your automatic stop settings still apply.");
            SetTip(end, $"Takes {what.ToLowerInvariant()} back from {row.Name} now, without waiting for {until:t}.");
        }
    }

    sealed class CellView
    {
        public Grid Root { get; } = new() { Height = 32 };
        public ToggleSwitch Switch { get; } = new()
        {
            OnContent = null,
            OffContent = null,
            // The template keeps room for an On/Off label; this panel has none.
            MinWidth = 0,
            Width = 40,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        readonly TextBlock dash = new() { Text = "–", HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        // Using it right now: camera, microphone, location, or screen capture.
        readonly Ellipse live = InUseDot();
        // Blocked once, but the app has updated since.
        readonly FontIcon stale = new()
        {
            Glyph = "\uE7BA", FontSize = 11,
            HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 0, 2, 0),
        };
        // Whether a service is running right now, whatever its switch says it may do:
        // filled green while it runs, a gray ring while it's stopped.
        readonly Ellipse state = new()
        {
            Width = 8, Height = 8,
            HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(4, 2, 0, 0),
            StrokeThickness = 1.5,
        };
        // Drawn over the switch, which stays there to click, tab to, and read out.
        readonly Border timed;
        readonly Border mixedPill = MixedPill();
        readonly string column;

        public CellView(PanelWindow panel, string column)
        {
            this.column = column;
            dash.Style = panel.Find("SecondaryText");
            live.HorizontalAlignment = HorizontalAlignment.Right;
            live.VerticalAlignment = VerticalAlignment.Top;
            live.Margin = new Thickness(0, 2, 4, 0);
            timed = panel.TimedPill("");
            foreach (var overlay in new[] { timed, mixedPill })
            {
                overlay.IsHitTestVisible = false;
                Raw(overlay);
            }
            stale.Style = panel.Find("Caution");
            state.Style = panel.Find("StoppedRing");
            Root.Children.Add(Switch);
            Root.Children.Add(timed);
            Root.Children.Add(mixedPill);
            Root.Children.Add(dash);
            Root.Children.Add(live);
            Root.Children.Add(state);
            Root.Children.Add(stale);
        }

        /// <param name="mixed">For a switch over several apps that's on for only some: what to say.</param>
        public void Update(Cell cell, string appName, bool busy, bool askForAdmin, string? mixed = null)
        {
            var now = DateTimeOffset.Now;
            var until = cell.On && cell.Until > now ? cell.Until : null;
            timed.Visibility = until is null ? Visibility.Collapsed : Visibility.Visible;
            mixedPill.Visibility = cell.On && mixed is not null ? Visibility.Visible : Visibility.Collapsed;
            var status = mixed ?? "";
            if (until is { } end)
            {
                var minutes = Allowances.MinutesLeft(end, now);
                ((TextBlock)((StackPanel)timed.Child).Children[1]).Text = Allowances.Compact(minutes);
                status = $"On for now, until {end:t}, {Settings.Describe(minutes)} left";
            }
            AutomationProperties.SetItemStatus(Switch, status);
            // The dash alone is read as "en dash", or not at all.
            AutomationProperties.SetName(dash, $"{column} doesn't apply");
            Switch.Visibility = cell.Enabled ? Visibility.Visible : Visibility.Collapsed;
            dash.Visibility = cell.Enabled ? Visibility.Collapsed : Visibility.Visible;
            live.Visibility = cell.InUse ? Visibility.Visible : Visibility.Collapsed;
            state.Visibility = cell.Active is null ? Visibility.Collapsed : Visibility.Visible;
            if (cell.Active == true)
            {
                state.Fill = RunningFill();
                state.Stroke = null;
            }
            else
            {
                state.Fill = null;
                // Back to the style's ring, which follows light and dark.
                state.ClearValue(Shape.StrokeProperty);
            }
            stale.Visibility = cell.Stale || cell.Caution ? Visibility.Visible : Visibility.Collapsed;
            if (Switch.IsOn != cell.On) Switch.IsOn = cell.On;
            Switch.IsEnabled = !busy;
            var help = cell.NeedsAdmin && cell.Enabled && askForAdmin ? cell.Help + " (asks for admin)" : cell.Help;
            SetTip(Root, help);
            AutomationProperties.SetName(Switch, $"{column} for {appName}");
            AutomationProperties.SetHelpText(Switch, help);
        }
    }

    // The DPI of the monitor at a point, to size the panel before it's on that monitor.

    static uint DpiAt(PointInt32 point)
    {
        var monitor = MonitorFromPoint(new POINT { x = point.X, y = point.Y }, 2); // MONITOR_DEFAULTTONEAREST
        return GetDpiForMonitor(monitor, 0, out var dpi, out _) == 0 ? dpi : 96;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct POINT { public int x, y; }

    [DllImport("user32.dll")]
    static extern nint MonitorFromPoint(POINT point, uint flags);

    [DllImport("shcore.dll")]
    static extern int GetDpiForMonitor(nint monitor, int type, out uint dpiX, out uint dpiY);

}
