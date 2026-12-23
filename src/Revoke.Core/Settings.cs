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
    ];
    public static readonly int[] TimeLimits = [15, 30, 60, 120, 240];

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
    /// <summary>Hosts every limited app may reach besides its developer's own.</summary>
    public List<string> ExtraInternetHosts { get; set; } = [];
    /// <summary>When access given for a while ends, by client key. Saved, so a Revoke that
    /// quit or crashed meanwhile still takes it back the next time it runs.</summary>
    public Dictionary<string, DateTimeOffset> NetworkAllowances { get; set; } = [];
    public Dictionary<string, DateTimeOffset> InternetAllowances { get; set; } = [];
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
        NetworkAllowances ??= [];
        InternetAllowances ??= [];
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
        WatchedVendors.Contains(Client.VendorKey(publisher)) || InWatchedFolder(client);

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
