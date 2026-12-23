using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Revoke.Core;
using Windows.Graphics;

namespace Revoke;

/// <summary>The settings window: automatic stops, which apps are watched, and sign-in.</summary>
public sealed partial class SettingsWindow : Window
{
    readonly Controller controller;
    readonly Dictionary<Client, (Grid Card, ToggleSwitch Switch)> appCards = [];
    List<Client> appOrder = [];
    List<Client> hiddenOrder = [];
    bool updating;

    internal SettingsWindow(Controller controller)
    {
        this.controller = controller;
        InitializeComponent();
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "icon.ico"));
        // The title bar follows light and dark mode, as the content does.
        AppWindow.TitleBar.PreferredTheme = Microsoft.UI.Windowing.TitleBarTheme.UseDefaultAppMode;
        var scale = GetDpiForWindow(Microsoft.UI.Win32Interop.GetWindowFromWindowId(AppWindow.Id)) / 96.0;
        AppWindow.Resize(new SizeInt32((int)(560 * scale), (int)(760 * scale)));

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
        Render(controller.View);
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

    (Grid, ToggleSwitch) MakeCard(KnownApp app)
    {
        var card = new Grid { Style = FindStyle("Card") };
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        card.ColumnDefinitions.Add(new ColumnDefinition());
        card.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        card.Children.Add(AppIcon(app));

        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock { Text = app.Name });
        text.Children.Add(new TextBlock
        {
            Text = (app.Publisher.Length > 0 ? app.Publisher : "Unsigned") + (app.Role is { } role ? $" · {role}" : ""),
            Style = FindStyle("Hint"),
        });
        ToolTipService.SetToolTip(text, app.Client.Key);
        Grid.SetColumn(text, 1);
        card.Children.Add(text);

        var toggle = new ToggleSwitch { IsOn = app.Watched };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(toggle, $"Watch {app.Name}");
        toggle.Toggled += async (_, _) =>
        {
            if (!updating) await controller.SetWatchedAsync(app.Client, toggle.IsOn);
        };
        Grid.SetColumn(toggle, 2);
        card.Children.Add(toggle);
        return (card, toggle);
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
