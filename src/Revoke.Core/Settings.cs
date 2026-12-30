using System.Text.Json;

namespace Revoke.Core;

/// <summary>Preferences, kept in %APPDATA%\Revoke\settings.json. Nothing leaves the PC.</summary>
public sealed class Settings
{
    /// <summary>Apps from these developers are watched unless unchecked, by the first word
    /// of the publisher or signer: "Anysphere, Inc." is Cursor, "Exafunction, Inc." is
    /// Windsurf and Devin Desktop.</summary>
    public static readonly string[] WatchedVendors = ["anthropic", "openai", "anysphere", "exafunction", "zed", "deepseek"];

    /// <summary>
    /// Programs watched by the folder they install into, for editors and agents whose
    /// signer is a company with a lot of unrelated software (Microsoft, GitHub, Amazon,
    /// Google, ByteDance's Trae, Tencent's CodeBuddy), or that aren't signed at all (VSCodium, Void,
    /// Antigravity). A folder name is matched whole, anywhere in the program's path, so it
    /// covers installs for one user (%LOCALAPPDATA%\Programs) and for everyone.
    /// </summary>
    public static readonly string[] WatchedFolders =
    [
        "microsoft vs code", "microsoft vs code insiders", "vscodium", "void",
        "antigravity", "antigravity ide", "kiro", "trae", "trae cn", "github copilot",
        "codebuddy", "codebuddy cn",
        "cursor", "t3code", "t3code-dev", "t3 code", "t3 code (beta)", "t3 code (dev)",
        "opencode", "opencode desktop", "zed", "zed preview",
    ];
    public static readonly int[] TimeLimits = [15, 30, 60, 120, 240];
    public static readonly int[] TimerChoices = [1, 5, 10, 15, 30, 60, 120, 240];

    /// <summary>Stop a watched app, and revoke its access, once its last window closes,
    /// rather than leaving it in the notification area.</summary>
    public bool RevokeOnClose { get; set; } = true;
    /// <summary>Revoke a developer's watched apps' links, startup and privacy access once the
    /// last of them quits. Off by default, as on macOS.</summary>
    public bool RevokeOnQuit { get; set; }
    public bool RevokeAfterLimit { get; set; }
    public int LimitMinutes { get; set; } = 30;
    public bool RevokeOnLock { get; set; }
    /// <summary>The automatic options also keep an app to its provider's hosts on the
    /// internet. Off unless the person asks, as on macOS. Revoke all watched always does.</summary>
    public bool RevokeLimitsInternet { get; set; }
    /// <summary>The tray lock opens only while a watched app is running, rather than also
    /// while one can capture the screen.</summary>
    public bool LockFollowsRunningOnly { get; set; }
    /// <summary>Watched apps from other developers, by client key.</summary>
    public HashSet<string> Added { get; set; } = [];
    /// <summary>Unwatched apps from the watched developers, by client key.</summary>
    public HashSet<string> Removed { get; set; } = [];
    /// <summary>Unwatched apps hidden from the panel's list of other apps, by client key.</summary>
    public HashSet<string> Hidden { get; set; } = [];
    /// <summary>Inbound rules Revoke switched off, by client key, to switch back on later.</summary>
    public Dictionary<string, List<string>> DisabledRules { get; set; } = [];
    /// <summary>How services started before Revoke changed them.</summary>
    public Dictionary<string, int> ServiceStarts { get; set; } = [];
    /// <summary>Services switched off in Revoke, which it stops whenever they start.</summary>
    public HashSet<string> KeepStopped { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Apps whose links and files Revoke asks about before they open them, by
    /// client key. Revoke takes them back whenever an app registers itself again.</summary>
    public HashSet<string> BlockLinks { get; set; } = [];
    /// <summary>Apps whose scheduled tasks Revoke switched off, by client key. Revoke
    /// switches one off again when the app registers it again, until Startup is switched on.</summary>
    public HashSet<string> KeepTasksOff { get; set; } = [];
    /// <summary>Hosts every limited app may reach besides its developer's own.</summary>
    public List<string> ExtraInternetHosts { get; set; } = [];
    /// <summary>When access given for a while ends, by client key. Saved, so a Revoke that
    /// quit or crashed meanwhile still takes it back the next time it runs.</summary>
    public Dictionary<string, DateTimeOffset> NetworkAllowances { get; set; } = [];
    public Dictionary<string, DateTimeOffset> InternetAllowances { get; set; } = [];
    /// <summary>Per-app timer and automatic revocation overrides, by client key.</summary>
    public Dictionary<string, SavedProfile> Profiles { get; set; } = [];
    /// <summary>The time limit never counts from before it was switched on.</summary>
    public DateTimeOffset LimitStart { get; set; }
    /// <summary>Settings open by themselves only the first time, to set Revoke up.</summary>
    public bool SetUp { get; set; }
    /// <summary>Confirm before stopping an app's service, which can break the app.</summary>
    public bool AskBeforeStoppingServices { get; set; } = true;
    /// <summary>Watched apps' services start only when the apps start them, not with Windows.</summary>
    public bool ServicesStartOnDemand { get; set; } = true;

    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Revoke", "settings.json");

    public static Settings Load()
    {
        Settings settings;
        try
        {
            settings = JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath), Json) ?? new();
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            settings = new();
        }
        settings.RepairAfterLoad();
        return settings;
    }

    internal void RepairAfterLoad()
    {
        if (!TimeLimits.Contains(LimitMinutes)) LimitMinutes = 30;
        Added ??= [];
        Removed ??= [];
        Hidden ??= [];
        DisabledRules ??= [];
        ServiceStarts ??= [];
        KeepStopped = new HashSet<string>(KeepStopped ?? [], StringComparer.OrdinalIgnoreCase);
        BlockLinks ??= [];
        KeepTasksOff ??= [];
        NetworkAllowances ??= [];
        InternetAllowances ??= [];
        Profiles ??= [];
        var repairedProfiles = new Dictionary<string, SavedProfile>();
        foreach (var (key, saved) in Profiles)
        {
            if (string.IsNullOrWhiteSpace(key) || saved is null) continue;
            var choices = (saved.Choices ?? PermissionProfile.Empty).Validated();
            if (choices.IsDefault && saved.LimitStart is null) continue;
            repairedProfiles[key] = new SavedProfile { Choices = choices, LimitStart = saved.LimitStart };
        }
        Profiles = repairedProfiles;
        ExtraInternetHosts = InternetHosts.Parse(string.Join(',', ExtraInternetHosts ?? []));
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        // Written whole and then moved into place, so a crash can't leave half a file.
        var temp = FilePath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(this, Json));
        File.Move(temp, FilePath, overwrite: true);
    }

    public static bool WatchedByDefault(Client client, string publisher) =>
        (client.IsCli && AgentCli.ById.ContainsKey(client.Key))
        || WatchedVendors.Contains(Client.VendorKey(publisher))
        || publisher.StartsWith("T3 Tools", StringComparison.OrdinalIgnoreCase)
        || InWatchedFolder(client);

    /// <summary>Developer key for quit grouping. Standalone CLIs are their own vendor so
    /// quitting a desktop app doesn't revoke them (except <c>cli:claude</c>, which shares Anthropic).</summary>
    public static string VendorOf(Client client, string publisher) =>
        client.IsCli
            ? (AgentCli.ById.TryGetValue(client.Key, out var cli) && cli.VendorOverride is { } vo ? vo : client.Key.ToLowerInvariant())
            : Client.VendorKey(publisher);

    public List<Client> ProfiledClients => Profiles
        .Where(pair => !pair.Value.Choices.IsDefault)
        .Select(pair => Client.FromKey(pair.Key))
        .OfType<Client>()
        .ToList();

    public PermissionProfile Profile(string clientKey) =>
        Profiles.TryGetValue(clientKey, out var saved) ? saved.Choices.Validated() : PermissionProfile.Empty;

    public bool HasCustomProfile(string clientKey) => !Profile(clientKey).IsDefault;

    public void SetProfile(PermissionProfile choices, string clientKey, DateTimeOffset? now = null)
    {
        var previous = Profile(clientKey);
        var next = choices.Validated();
        if (previous == next) return;
        var start = Profiles.TryGetValue(clientKey, out var existing) ? existing.LimitStart : null;
        if (previous.LimitMinutes != next.LimitMinutes)
        {
            // A newly chosen limit counts from now. Returning to a global limit also starts
            // a fresh interval so existing grants aren't revoked on the spot.
            var enabled = next.LimitMinutes is { } minutes ? minutes > 0 : RevokeAfterLimit;
            start = enabled ? (now ?? DateTimeOffset.Now) : null;
        }
        if (next.IsDefault && start is null) Profiles.Remove(clientKey);
        else Profiles[clientKey] = new SavedProfile { Choices = next, LimitStart = start };
    }

    public bool HasTimeLimits =>
        RevokeAfterLimit || Profiles.Values.Any(p => p.Choices.LimitMinutes is > 0);

    public AccessLimit? TimeLimit(Client client, string publisher)
    {
        if (!IsWatched(client, publisher)) return null;
        var saved = Profiles.GetValueOrDefault(client.Key);
        var start = saved?.LimitStart ?? DateTimeOffset.MinValue;
        if (saved?.Choices.LimitMinutes is { } minutes)
            return minutes == 0 ? null : new AccessLimit(minutes, start);
        if (!RevokeAfterLimit) return null;
        return new AccessLimit(LimitMinutes, LimitStart > start ? LimitStart : start);
    }

    public bool ShouldRevoke(Client client, string publisher, RevocationTrigger trigger)
    {
        if (!IsWatched(client, publisher)) return false;
        var profile = Profile(client.Key);
        return trigger switch
        {
            RevocationTrigger.Manual => true,
            RevocationTrigger.Close => profile.RevokeOnClose ?? RevokeOnClose,
            RevocationTrigger.Quit q =>
                (q.Vendor.Length == 0 ? client == q.QuittingClient : VendorOf(client, publisher) == q.Vendor)
                && (profile.RevokeOnQuit ?? RevokeOnQuit),
            RevocationTrigger.Lock => profile.RevokeOnLock ?? RevokeOnLock,
            _ => false,
        };
    }

    public bool LimitsInternetOnRevoke(string clientKey) =>
        Profile(clientKey).RevokeLimitsInternet ?? RevokeLimitsInternet;

    /// <summary>One answer covers the whole chain. Never offer more timed access than
    /// requested or than any affected app's profile allows.</summary>
    public int RequestMinutes(int requested, IEnumerable<string> clientKeys, Pane pane)
    {
        var result = Math.Clamp(requested, 1, AccessRequest.MaxMinutes);
        foreach (var key in clientKeys)
        {
            if (Profile(key).NetworkMinutes(pane) is { } limit)
                result = Math.Min(result, limit);
        }
        return result;
    }

    static bool InWatchedFolder(Client client) =>
        client.Kind == ClientKind.Exe
        && client.Id.Split('\\')[..^1].Any(folder => WatchedFolders.Contains(folder));

    public bool IsWatched(Client client, string publisher) =>
        !Removed.Contains(client.Key) && (Added.Contains(client.Key) || WatchedByDefault(client, publisher));

    public void SetWatched(Client client, string publisher, bool watched)
    {
        var byDefault = WatchedByDefault(client, publisher);
        if (watched)
        {
            Removed.Remove(client.Key);
            if (!byDefault) Added.Add(client.Key);
        }
        else
        {
            Added.Remove(client.Key);
            if (byDefault) Removed.Add(client.Key);
        }
    }

    public void SetRevokeAfterLimit(bool on)
    {
        // Count from now, so switching this on doesn't stop an app that has been running
        // for hours on the spot.
        if (on && !RevokeAfterLimit) LimitStart = DateTimeOffset.Now;
        RevokeAfterLimit = on;
    }

    public static string Describe(int minutes) => minutes switch
    {
        1 => "1 minute",
        < 60 => $"{minutes} minutes",
        60 => "1 hour",
        _ when minutes % 60 == 0 => $"{minutes / 60} hours",
        _ => $"{minutes / 60} {(minutes / 60 == 1 ? "hour" : "hours")} {minutes % 60} {(minutes % 60 == 1 ? "minute" : "minutes")}",
    };
}
