using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Revoke.Core;
using Windows.Graphics;

namespace Revoke;

/// <summary>The settings window: automatic stops, which apps are watched, and sign-in.</summary>
public sealed partial class SettingsWindow : Window
{
    readonly Controller controller;
    readonly Dictionary<Client, (Grid Card, ToggleSwitch Switch, Button ProfileButton)> appCards = [];
    List<Client> appOrder = [];
    List<Client> hiddenOrder = [];
    Client? pendingProfile;
    bool profileDialogOpen;
    bool updating;

    internal SettingsWindow(Controller controller)
    {
        this.controller = controller;
        InitializeComponent();
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "icon.ico"));
        // The title bar follows light and dark mode, as the content does.
        AppWindow.TitleBar.PreferredTheme = TitleBarTheme.UseDefaultAppMode;
        var scale = GetDpiForWindow(Microsoft.UI.Win32Interop.GetWindowFromWindowId(AppWindow.Id)) / 96.0;
        var workArea = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary).WorkArea;
        var height = Math.Max((int)(360 * scale), Math.Min((int)(760 * scale), workArea.Height - (int)(32 * scale)));
        AppWindow.Resize(new SizeInt32((int)(560 * scale), height));

        foreach (var minutes in Settings.TimeLimits)
        {
            Limit.Items.Add(new ComboBoxItem { Content = Settings.Describe(minutes), Tag = minutes });
        }
        controller.Changed += Render;
        Closed += (_, _) => controller.Changed -= Render;
        // Logos have a file for light backgrounds and one for dark, so the cards are made again.
        ((FrameworkElement)Content).ActualThemeChanged += (_, _) =>
        {
            appCards.Clear();
            appOrder = [];
            hiddenOrder = [];
            Render(controller.View);
        };
        ((FrameworkElement)Content).Loaded += (_, _) =>
        {
            if (pendingProfile is { } target)
            {
                pendingProfile = null;
                _ = ShowProfileDialogAsync(target);
            }
        };
        Render(controller.View);
    }

    internal void OpenProfile(Client client)
    {
        if (!((FrameworkElement)Content).IsLoaded || ((FrameworkElement)Content).XamlRoot is null)
        {
            pendingProfile = client;
            return;
        }
        _ = ShowProfileDialogAsync(client);
    }

    bool OnLight => ((FrameworkElement)Content).ActualTheme == ElementTheme.Light;

    void Render(View view)
    {
        updating = true;
        RevokeOnClose.IsOn = view.RevokeOnClose;
        RevokeOnQuit.IsOn = view.RevokeOnQuit;
        GiveLinksBack.IsEnabled = view.LinksGuarded && !view.Busy;
        if (ExtraInternetHosts.FocusState == FocusState.Unfocused && ExtraInternetHosts.Text != view.ExtraInternetHosts)
        {
            ExtraInternetHosts.Text = view.ExtraInternetHosts;
        }
        RevokeAfterLimit.IsOn = view.RevokeAfterLimit;
        RevokeOnLock.IsOn = view.RevokeOnLock;
        LaunchAtLogin.IsOn = view.LaunchAtLogin;
        RevokeLimitsInternet.IsOn = view.RevokeLimitsInternet;
        LockOpens.SelectedIndex = view.LockFollowsRunningOnly ? 1 : 0;
        AskBeforeStoppingServices.IsOn = view.AskBeforeStoppingServices;
        ServicesStartOnDemand.IsOn = view.ServicesStartOnDemand;
        Limit.SelectedIndex = Array.IndexOf(Settings.TimeLimits, view.LimitMinutes);
        Limit.IsEnabled = view.RevokeAfterLimit;
        HelperStatus.Text = (view.HelperInstalled, view.HelperRunning, view.HelperCurrent) switch
        {
            (true, false, _) => "Installed but not running, so firewall and service changes ask for admin. Starting it asks for admin once.",
            (true, true, true) => "Running. Firewall and service changes for Anthropic and OpenAI apps happen without a UAC prompt. Other apps still ask.",
            (true, true, false) => "A newer helper came with this version of Revoke. Updating it asks for admin once.",
            _ => "Makes firewall and service changes without a UAC prompt each time. It's a small Windows service only your account can use, and installing it asks for admin once.",
        };
        HelperStatus.Style = FindStyle(view.HelperInstalled && !view.HelperRunning ? "HintError" : "Hint");
        HelperButton.Content = (view.HelperInstalled, view.HelperRunning, view.HelperCurrent) switch
        {
            (true, false, _) => "Start",
            (true, true, true) => "Remove",
            (true, true, false) => "Update",
            _ => "Install",
        };
        HelperButton.IsEnabled = !view.Busy;

        foreach (var app in view.Known)
        {
            if (!appCards.TryGetValue(app.Client, out var card)) appCards[app.Client] = card = MakeCard(app);
            if (card.Switch.IsOn != app.Watched) card.Switch.IsOn = app.Watched;
            card.ProfileButton.Content = app.HasCustomProfile ? "Custom…" : "Profile…";
            AutomationProperties.SetName(card.ProfileButton, $"Permission profile for {app.Name}");
            AutomationProperties.SetItemStatus(card.ProfileButton, app.HasCustomProfile ? "Custom" : "Defaults");
        }
        var order = view.Known.Select(a => a.Client).ToList();
        if (!order.SequenceEqual(appOrder))
        {
            appOrder = order;
            Apps.Children.Clear();
            foreach (var client in order) Apps.Children.Add(appCards[client].Card);
            if (order.Count == 0)
            {
                Apps.Children.Add(new TextBlock { Text = "Open an app to add it here.", Margin = new Thickness(2, 0, 0, 0) });
            }
        }
        var hidden = view.Hidden.Select(a => a.Client).ToList();
        if (!hidden.SequenceEqual(hiddenOrder))
        {
            hiddenOrder = hidden;
            Hidden.Children.Clear();
            foreach (var app in view.Hidden) Hidden.Children.Add(MakeHiddenCard(app));
            HiddenSection.Visibility = hidden.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        updating = false;
    }

    Grid MakeHiddenCard(KnownApp app)
    {
        var card = new Grid { Style = FindStyle("Card") };
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.ColumnDefinitions.Add(new ColumnDefinition());
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var icon = AppIcon(app);
        card.Children.Add(icon);

        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock { Text = app.Name });
        text.Children.Add(new TextBlock { Text = app.Publisher.Length > 0 ? app.Publisher : "Unsigned", Style = FindStyle("Hint") });
        Grid.SetColumn(text, 1);
        card.Children.Add(text);

        var show = new Button { Content = "Show", VerticalAlignment = VerticalAlignment.Center };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(show, $"Show {app.Name}");
        show.Click += async (_, _) => await controller.SetHiddenAsync(app.Client, false);
        Grid.SetColumn(show, 2);
        card.Children.Add(show);
        return card;
    }

    FrameworkElement AppIcon(KnownApp app)
    {
        FrameworkElement icon = app.Icon is { } logo
            ? new Image { Source = new BitmapImage(new Uri(logo.For(OnLight))) { DecodePixelWidth = 48 }, Width = 24, Height = 24 }
            : new Border
            {
                Width = 24, Height = 24, CornerRadius = new CornerRadius(4),
                Style = FindStyle("Glyph"),
                Child = new TextBlock
                {
                    Text = app.Name[..1].ToUpperInvariant(), FontSize = 12,
                    HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                },
            };
        icon.VerticalAlignment = VerticalAlignment.Center;
        // The name beside it says the same.
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetAccessibilityView(icon, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        if (icon is Border { Child: { } letter })
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetAccessibilityView(letter, Microsoft.UI.Xaml.Automation.Peers.AccessibilityView.Raw);
        return icon;
    }

    (Grid, ToggleSwitch, Button) MakeCard(KnownApp app)
    {
        var card = new Grid { Style = FindStyle("Card") };
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.ColumnDefinitions.Add(new ColumnDefinition());
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        card.Children.Add(AppIcon(app));

        var publisher = app.Publisher.Length > 0 ? app.Publisher : (app.Client.IsCli ? "Command-line tool" : "Unsigned");
        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock { Text = app.Name });
        text.Children.Add(new TextBlock
        {
            Text = publisher + (app.Role is { } role ? $" · {role}" : ""),
            Style = FindStyle("Hint"),
        });
        ToolTipService.SetToolTip(text, app.Client.Key);
        Grid.SetColumn(text, 1);
        card.Children.Add(text);

        var profile = new Button
        {
            Content = app.HasCustomProfile ? "Custom…" : "Profile…",
            VerticalAlignment = VerticalAlignment.Center,
        };
        AutomationProperties.SetName(profile, $"Permission profile for {app.Name}");
        AutomationProperties.SetItemStatus(profile, app.HasCustomProfile ? "Custom" : "Defaults");
        ToolTipService.SetToolTip(profile, $"Set network timers and automatic stop rules for {app.Name}.");
        var target = app.Client;
        profile.Click += (_, _) => _ = ShowProfileDialogAsync(target);
        Grid.SetColumn(profile, 2);
        card.Children.Add(profile);

        var toggle = new ToggleSwitch { IsOn = app.Watched };
        AutomationProperties.SetName(toggle, $"Watch {app.Name}");
        toggle.Toggled += async (_, _) =>
        {
            if (!updating) await controller.SetWatchedAsync(app.Client, toggle.IsOn);
        };
        Grid.SetColumn(toggle, 3);
        card.Children.Add(toggle);
        return (card, toggle, profile);
    }

    async Task ShowProfileDialogAsync(Client client)
    {
        if (profileDialogOpen || ((FrameworkElement)Content).XamlRoot is not { } xamlRoot) return;
        profileDialogOpen = true;
        try
        {
            var data = await controller.GetProfileSnapshotAsync(client);
            var app = data.App ?? new KnownApp(client, client.Key, "", false, null);
            var draft = data.Profile;

            var scale = GetDpiForWindow(Microsoft.UI.Win32Interop.GetWindowFromWindowId(AppWindow.Id)) / 96.0;
            var windowDipHeight = AppWindow.ClientSize.Height / (scale > 0 ? scale : 1.0);

            var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
            header.Children.Add(AppIcon(app));
            var titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            titleStack.Children.Add(new TextBlock { Text = app.Name, Style = (Style)Application.Current.Resources["SubtitleTextBlockStyle"] });
            titleStack.Children.Add(new TextBlock { Text = client.Key, Style = FindStyle("Hint"), IsTextSelectionEnabled = true });
            header.Children.Add(titleStack);

            var localPicker = MakeDurationPicker("Local network", draft.LocalNetworkMinutes, automatic: false, data.RevokeAfterLimit, data.LimitMinutes);
            var internetPicker = MakeDurationPicker("Internet", draft.InternetMinutes, automatic: false, data.RevokeAfterLimit, data.LimitMinutes);
            var limitInternetPicker = MakeBoolPicker("Limit the internet", draft.RevokeLimitsInternet, data.RevokeLimitsInternet);
            var timeLimitPicker = MakeDurationPicker("Time limit", draft.LimitMinutes, automatic: true, data.RevokeAfterLimit, data.LimitMinutes);
            var closePicker = MakeBoolPicker("When the last window closes", draft.RevokeOnClose, data.RevokeOnClose);
            var quitPicker = MakeBoolPicker("When the last app quits", draft.RevokeOnQuit, data.RevokeOnQuit);
            var lockPicker = MakeBoolPicker("When you lock the PC or it sleeps", draft.RevokeOnLock, data.RevokeOnLock);

            var automaticNote = !app.Watched
                ? "These rules are paused until you watch this app in Settings."
                : client.IsCli
                    ? "Time limit and lock or sleep apply to this CLI; last window close and quit apply to desktop apps. A new time limit starts when you save. Revoke must be running."
                    : "Quit applies when the last watched app from this developer quits. A new time limit starts when you save. Revoke must be running.";

            var sections = new StackPanel { Spacing = 16, Margin = new Thickness(0, 0, 12, 0) };
            sections.Children.Add(MakeProfileSection(
                "Network access",
                "With the admin helper running, these timers apply when you lift a block. They also shorten longer requests. Keep on remains available. Saving leaves active network timers alone.",
                localPicker.Row, internetPicker.Row));
            sections.Children.Add(MakeProfileSection(
                "When stopping automatically",
                "Revoke always ends temporary internet access. Limiting also restricts ongoing access to the app's provider and your extra allowed hosts.",
                limitInternetPicker.Row));
            sections.Children.Add(MakeProfileSection(
                "Stop automatically",
                automaticNote,
                timeLimitPicker.Row, closePicker.Row, quitPicker.Row, lockPicker.Row));

            var useDefaults = new Button { Content = "Use defaults", HorizontalAlignment = HorizontalAlignment.Left };
            ToolTipService.SetToolTip(useDefaults, "Reset this app's choices. Choose Save to apply them.");
            sections.Children.Add(useDefaults);

            PermissionProfile ReadDraft() => new()
            {
                LocalNetworkMinutes = (int?)((ComboBoxItem?)localPicker.Box.SelectedItem)?.Tag,
                InternetMinutes = (int?)((ComboBoxItem?)internetPicker.Box.SelectedItem)?.Tag,
                RevokeLimitsInternet = (bool?)((ComboBoxItem?)limitInternetPicker.Box.SelectedItem)?.Tag,
                LimitMinutes = (int?)((ComboBoxItem?)timeLimitPicker.Box.SelectedItem)?.Tag,
                RevokeOnClose = (bool?)((ComboBoxItem?)closePicker.Box.SelectedItem)?.Tag,
                RevokeOnQuit = (bool?)((ComboBoxItem?)quitPicker.Box.SelectedItem)?.Tag,
                RevokeOnLock = (bool?)((ComboBoxItem?)lockPicker.Box.SelectedItem)?.Tag,
            };

            void SyncDefaultsVisibility() =>
                useDefaults.Visibility = ReadDraft().IsDefault ? Visibility.Collapsed : Visibility.Visible;

            foreach (var box in new[] { localPicker.Box, internetPicker.Box, limitInternetPicker.Box, timeLimitPicker.Box, closePicker.Box, quitPicker.Box, lockPicker.Box })
            {
                box.SelectionChanged += (_, _) => SyncDefaultsVisibility();
            }
            useDefaults.Click += (_, _) =>
            {
                localPicker.Box.SelectedIndex = 0;
                internetPicker.Box.SelectedIndex = 0;
                limitInternetPicker.Box.SelectedIndex = 0;
                timeLimitPicker.Box.SelectedIndex = 0;
                closePicker.Box.SelectedIndex = 0;
                quitPicker.Box.SelectedIndex = 0;
                lockPicker.Box.SelectedIndex = 0;
                SyncDefaultsVisibility();
            };
            SyncDefaultsVisibility();

            var scroll = new ScrollViewer
            {
                MaxHeight = Math.Max(180, Math.Min(460, windowDipHeight - 240)),
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = sections,
            };

            var body = new StackPanel { Spacing = 14, MinWidth = 380 };
            body.Children.Add(header);
            body.Children.Add(scroll);

            var dialog = new ContentDialog
            {
                XamlRoot = xamlRoot,
                Title = "Permission profile",
                Content = body,
                PrimaryButtonText = "Save",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
            };

            if (await dialog.ShowAsync() == ContentDialogResult.Primary)
            {
                await controller.SetProfileAsync(client, ReadDraft());
            }
        }
        finally
        {
            profileDialogOpen = false;
        }
    }

    StackPanel MakeProfileSection(string title, string note, params FrameworkElement[] rows)
    {
        var section = new StackPanel { Spacing = 6 };
        section.Children.Add(new TextBlock { Text = title, Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"] });
        var box = new StackPanel { Spacing = 8 };
        foreach (var row in rows) box.Children.Add(row);
        var card = new Border
        {
            Background = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardBackgroundFillColorDefaultBrush"],
            BorderBrush = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["CardStrokeColorDefaultBrush"],
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(12, 10, 12, 10),
            Child = box,
        };
        section.Children.Add(card);
        section.Children.Add(new TextBlock { Text = note, Style = FindStyle("Hint") });
        return section;
    }

    static (Grid Row, ComboBox Box) MakeBoolPicker(string label, bool? selected, bool fallback)
    {
        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition());
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.Children.Add(new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap });
        var box = new ComboBox { MinWidth = 148, VerticalAlignment = VerticalAlignment.Center };
        box.Items.Add(new ComboBoxItem { Content = fallback ? "Default (On)" : "Default (Off)", Tag = null });
        box.Items.Add(new ComboBoxItem { Content = "On", Tag = true });
        box.Items.Add(new ComboBoxItem { Content = "Off", Tag = false });
        box.SelectedIndex = selected switch { true => 1, false => 2, _ => 0 };
        AutomationProperties.SetName(box, label);
        Grid.SetColumn(box, 1);
        row.Children.Add(box);
        return (row, box);
    }

    static (Grid Row, ComboBox Box) MakeDurationPicker(string label, int? selected, bool automatic, bool globalAfterLimit, int globalLimitMinutes)
    {
        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition());
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.Children.Add(new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap });
        var box = new ComboBox { MinWidth = 148, VerticalAlignment = VerticalAlignment.Center };
        var fallback = globalAfterLimit ? Settings.Describe(globalLimitMinutes) : "Off";
        box.Items.Add(new ComboBoxItem { Content = automatic ? $"Default ({fallback})" : "Keep on", Tag = null });
        if (automatic) box.Items.Add(new ComboBoxItem { Content = "Off", Tag = 0 });
        foreach (var minutes in Settings.TimerChoices)
        {
            box.Items.Add(new ComboBoxItem { Content = Settings.Describe(minutes), Tag = minutes });
        }
        var selectedIndex = 0;
        for (var i = 0; i < box.Items.Count; i++)
        {
            if (Equals(((ComboBoxItem)box.Items[i]).Tag, selected))
            {
                selectedIndex = i;
                break;
            }
        }
        box.SelectedIndex = selectedIndex;
        AutomationProperties.SetName(box, label);
        Grid.SetColumn(box, 1);
        row.Children.Add(box);
        return (row, box);
    }

    Style FindStyle(string key) => (Style)((StackPanel)((ScrollViewer)Content).Content).Resources[key];

    async void Option_Toggled(object sender, RoutedEventArgs e)
    {
        if (updating) return;
        var toggle = (ToggleSwitch)sender;
        var on = toggle.IsOn;
        if (toggle == LaunchAtLogin)
        {
            controller.SetLaunchAtLogin(on);
            return;
        }
        if (toggle == ServicesStartOnDemand)
        {
            await controller.ActAsync(m => m.SetServicesStartOnDemand(on));
            return;
        }
        await controller.ChangeSettingsAsync(settings =>
        {
            if (toggle == RevokeOnClose) settings.RevokeOnClose = on;
            else if (toggle == RevokeOnQuit) settings.RevokeOnQuit = on;
            else if (toggle == RevokeOnLock) settings.RevokeOnLock = on;
            else if (toggle == RevokeAfterLimit) settings.SetRevokeAfterLimit(on);
            else if (toggle == RevokeLimitsInternet) settings.RevokeLimitsInternet = on;
            else if (toggle == AskBeforeStoppingServices) settings.AskBeforeStoppingServices = on;
        });
    }

    async void Limit_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (updating || Limit.SelectedItem is not ComboBoxItem { Tag: int minutes }) return;
        await controller.ChangeSettingsAsync(settings => settings.LimitMinutes = minutes);
    }

    async void LockOpens_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (updating) return;
        var runningOnly = LockOpens.SelectedIndex == 1;
        await controller.ChangeSettingsAsync(settings => settings.LockFollowsRunningOnly = runningOnly);
    }

    async void Helper_Click(object sender, RoutedEventArgs e)
    {
        var view = controller.View;
        await controller.SetHelperAsync(install: !view.HelperInstalled || !view.HelperRunning || !view.HelperCurrent);
    }

    async void GiveLinksBack_Click(object sender, RoutedEventArgs e) => await controller.ActAsync(m => m.GiveAllLinksBack());

    async void ExtraInternetHosts_LostFocus(object sender, RoutedEventArgs e) => await SaveExtraInternetHostsAsync();

    async void ExtraInternetHosts_KeyDown(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        if (e.Key == Windows.System.VirtualKey.Enter)
        {
            e.Handled = true;
            await SaveExtraInternetHostsAsync();
        }
    }

    async Task SaveExtraInternetHostsAsync()
    {
        if (updating) return;
        var parsed = InternetHosts.Parse(ExtraInternetHosts.Text);
        var formatted = string.Join(", ", parsed);
        updating = true;
        if (ExtraInternetHosts.Text != formatted) ExtraInternetHosts.Text = formatted;
        updating = false;
        if (formatted == controller.View.ExtraInternetHosts) return;
        await controller.ChangeSettingsAsync(settings => settings.ExtraInternetHosts = parsed);
    }

    void Quit_Click(object sender, RoutedEventArgs e) => App.Current.Quit();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern uint GetDpiForWindow(nint hwnd);
}
