using Microsoft.UI.Dispatching;
using Microsoft.Win32;
using Revoke.Core;

namespace Revoke;

/// <summary>Everything the windows show, captured at one moment.</summary>
sealed record View(
    Snapshot Snapshot,
    Activity? Activity,
    bool Busy,
    bool RevokeOnClose,
    bool RevokeOnQuit,
    bool RevokeAfterLimit,
    int LimitMinutes,
    bool RevokeOnLock,
    bool LaunchAtLogin,
    bool HelperInstalled,
    bool HelperCurrent,
    bool HelperRunning,
    bool AskBeforeStoppingServices,
    bool ServicesStartOnDemand,
    IReadOnlyList<KnownApp> Known,
    IReadOnlyList<KnownApp> Hidden,
    bool LinksGuarded,
    string ExtraInternetHosts,
    bool RevokeLimitsInternet,
    bool LockFollowsRunningOnly)
{
    public static readonly View Empty = new(Snapshot.Empty, null, false, true, false, false, 30, false, false, false, true, false, true, false, [], [], false, "", false, false);
}

/// <summary>
/// Owns the model. Every read and change runs off the UI thread, one at a time, so
/// the panel never freezes, not even while the admin prompt is up. After each one,
/// the windows and the tray icon get a fresh <see cref="View"/>.
/// </summary>
sealed class Controller
{
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(2);

    readonly DispatcherQueue ui;
    readonly SemaphoreSlim gate = new(1, 1);
    readonly DispatcherQueueTimer timer;
    Model? model;
    bool busy;

    public View View { get; private set; } = View.Empty;

    /// <summary>Raised on the UI thread after every change.</summary>
    public event Action<View>? Changed;

    public Controller(DispatcherQueue ui)
    {
        this.ui = ui;
        timer = ui.CreateTimer();
        timer.Interval = TickInterval;
        timer.Tick += (_, _) => _ = Background(m => m.Tick());
    }

    public async Task StartAsync()
    {
        await gate.WaitAsync();
        try
        {
            var view = await Task.Run(() =>
            {
                model = new Model();
                return Capture(model);
            });
            Publish(view);
        }
        finally
        {
            gate.Release();
        }
        timer.Start();
    }

    public bool FirstRun
    {
        get
        {
            if (model is null || model.Settings.SetUp) return false;
            model.Settings.SetUp = true;
            try { model.Settings.Save(); } catch (IOException) { }
            return true;
        }
    }

    /// <summary>Reads everything again now, as when the panel opens.</summary>
    public Task RefreshAsync() => Background(m => { m.Refresh(force: true); return null; });

    /// <summary>A change the person asked for: the UI shows it's busy until it's done.</summary>
    public async Task<Activity?> ActAsync(Func<Model, Activity> action)
    {
        busy = true;
        Publish(View with { Busy = true });
        try
        {
            await gate.WaitAsync();
            try
            {
                var (activity, view) = await Task.Run(() =>
                {
                    var activity = action(model!);
                    return (activity, Capture(model!));
                });
                busy = false;
                Publish(view);
                return activity;
            }
            finally
            {
                gate.Release();
            }
        }
        finally
        {
            if (busy)
            {
                busy = false;
                Publish(View with { Busy = false });
            }
        }
    }

    /// <summary>Background work: ticks, refreshes and the automatic revocations. Ticks and
    /// refreshes are skipped, rather than queued, while something else holds the model;
    /// changes the person made <paramref name="wait"/> their turn.</summary>
    async Task Background(Func<Model, Activity?> work, bool wait = false)
    {
        if (model is null) return;
        if (wait) await gate.WaitAsync();
        else if (!await gate.WaitAsync(0)) return;
        try
        {
            Publish(await Task.Run(() =>
            {
                work(model);
                return Capture(model);
            }));
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>The session locked or the PC is going to sleep.</summary>
    public Task LockedAsync(string reason) => Background(m => m.Locked(reason), wait: true);

    public async Task<bool> RefreshAndCheckLocalNetworkBlockedAsync(IReadOnlyList<Client> clients, Client primary)
    {
        if (model is null) return false;
        await gate.WaitAsync();
        try
        {
            var (blocked, view) = await Task.Run(() =>
            {
                model.Refresh(force: true);
                var anyBlocked = clients.Any(model.IsLocalNetworkBlocked) || model.IsLocalNetworkBlocked(primary);
                return (anyBlocked, Capture(model));
            });
            Publish(view);
            return blocked;
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<bool> RefreshAndCheckInternetLimitedAsync(IReadOnlyList<Client> clients, Client primary)
    {
        if (model is null) return false;
        await gate.WaitAsync();
        try
        {
            var (limited, view) = await Task.Run(() =>
            {
                model.Refresh(force: true);
                var anyLimited = clients.Any(model.IsInternetLimited) || model.IsInternetLimited(primary);
                return (anyLimited, Capture(model));
            });
            Publish(view);
            return limited;
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<(bool Watched, string Name)> InspectClientAsync(Client client)
    {
        if (model is null) return (false, client.Key);
        await gate.WaitAsync();
        try
        {
            return await Task.Run(() =>
            {
                var row = model.RowFor(client);
                var watched = row?.Watched ?? model.Settings.IsWatched(client, "");
                var name = model.DisplayName(client);
                return (watched, name);
            });
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<List<Client>> RefreshAndGetHeldAsync(IReadOnlyList<Client> clients, Pane pane)
    {
        if (model is null) return [];
        await gate.WaitAsync();
        try
        {
            var (held, view) = await Task.Run(() =>
            {
                model.Refresh(force: true);
                return (model.HeldClients(clients, pane), Capture(model));
            });
            Publish(view);
            return held;
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<int> RequestMinutesAsync(int requested, IEnumerable<Client> held, Pane pane)
    {
        if (model is null) return Math.Clamp(requested, 1, AccessRequest.MaxMinutes);
        await gate.WaitAsync();
        try
        {
            return await Task.Run(() => model.Settings.RequestMinutes(requested, held.Select(c => c.Key), pane));
        }
        finally
        {
            gate.Release();
        }
    }

    public async Task<(KnownApp? App, PermissionProfile Profile, bool RevokeOnClose, bool RevokeOnQuit,
        bool RevokeAfterLimit, int LimitMinutes, bool RevokeOnLock, bool RevokeLimitsInternet)> GetProfileSnapshotAsync(Client client)
    {
        if (model is null) return (null, PermissionProfile.Empty, true, false, false, 30, false, false);
        await gate.WaitAsync();
        try
        {
            return await Task.Run(() => (
                model.KnownAppFor(client),
                model.Settings.Profile(client.Key),
                model.Settings.RevokeOnClose,
                model.Settings.RevokeOnQuit,
                model.Settings.RevokeAfterLimit,
                model.Settings.LimitMinutes,
                model.Settings.RevokeOnLock,
                model.Settings.RevokeLimitsInternet));
        }
        finally
        {
            gate.Release();
        }
    }

    public Task SetProfileAsync(Client client, PermissionProfile choices) => Background(m =>
    {
        m.Settings.SetProfile(choices, client.Key);
        m.Settings.Save();
        m.Refresh(force: true);
        return null;
    }, wait: true);

    public Task<Activity?> SetTimerAsync(Client client, Pane pane, NetworkDuration duration, DateTimeOffset? replacing = null) =>
        ActAsync(m => m.SetTimer(client, pane, duration, replacing));

    public Task<Activity?> AllowNetworkAsync(IReadOnlyList<Client> clients, Pane pane, NetworkDuration duration, string displayName) =>
        ActAsync(m => m.AllowNetwork(clients, pane, duration, displayName));

    public Task<Activity?> AllowLocalNetworkTemporarilyAsync(IReadOnlyList<Client> clients, int minutes, string displayName) =>
        ActAsync(m => m.AllowLocalNetworkTemporarily(clients, minutes, displayName));

    public Task<Activity?> AllowInternetTemporarilyAsync(IReadOnlyList<Client> clients, int minutes, string displayName) =>
        ActAsync(m => m.AllowInternetTemporarily(clients, minutes, displayName));

    public Task<Activity?> OpenPrivacySettingsAsync(Pane pane, string displayName) =>
        ActAsync(m => m.OpenPrivacySettings(pane, displayName));

    public Task NoteAsync(string text, bool isError = false) =>
        Background(m => m.Note(text, isError), wait: true);

    public Task ChangeSettingsAsync(Action<Settings> change) => Background(m =>
    {
        change(m.Settings);
        m.Settings.Save();
        m.Refresh();
        return null;
    }, wait: true);

    public Task SetWatchedAsync(Client client, bool watched) => Background(m =>
    {
        m.SetWatched(client, watched);
        return null;
    }, wait: true);

    public Task SetHiddenAsync(Client client, bool hidden) => Background(m =>
    {
        m.SetHidden(client, hidden);
        return null;
    }, wait: true);

    /// <summary>Installs, updates or removes the helper, behind one UAC prompt.</summary>
    public Task<Activity?> SetHelperAsync(bool install) => ActAsync(_ =>
    {
        var error = install ? Helper.Install() : Helper.Uninstall();
        return error is not null
            ? Activity.Now($"Couldn't {(install ? "install" : "remove")} the helper: {error}", true)
            : Activity.Now(install ? "Installed the helper: no more admin prompts for watched apps" : "Removed the helper");
    });

    public void SetLaunchAtLogin(bool on)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (on) key.SetValue("Revoke", $"\"{Environment.ProcessPath}\" --background");
        else key.DeleteValue("Revoke", throwOnMissingValue: false);
        Publish(View with { LaunchAtLogin = LaunchAtLogin() });
    }

    static bool LaunchAtLogin() => Registry.CurrentUser.OpenSubKey(RunKey)?.GetValue("Revoke") is string;

    View Capture(Model m) => new(
        m.Snapshot,
        m.LastActivity,
        busy,
        m.Settings.RevokeOnClose,
        m.Settings.RevokeOnQuit,
        m.Settings.RevokeAfterLimit,
        m.Settings.LimitMinutes,
        m.Settings.RevokeOnLock,
        LaunchAtLogin(),
        Helper.IsInstalled,
        Helper.IsCurrent,
        Helper.IsRunning,
        m.Settings.AskBeforeStoppingServices,
        m.Settings.ServicesStartOnDemand,
        m.KnownApps(),
        m.HiddenApps(),
        m.Settings.BlockLinks.Count > 0,
        string.Join(", ", m.Settings.ExtraInternetHosts),
        m.Settings.RevokeLimitsInternet,
        m.Settings.LockFollowsRunningOnly);

    void Publish(View view)
    {
        if (!ui.HasThreadAccess)
        {
            ui.TryEnqueue(() => Publish(view));
            return;
        }
        View = view;
        Changed?.Invoke(view);
    }
}
