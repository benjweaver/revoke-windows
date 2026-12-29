namespace Revoke.Core;

/// <summary>
/// Per-app overrides. Null properties inherit the global setting in <see cref="Settings"/>
/// (or keep untimed network access / the requested duration for network timers).
/// </summary>
public sealed record PermissionProfile
{
    public bool? RevokeOnClose { get; init; }
    public bool? RevokeOnQuit { get; init; }
    public bool? RevokeOnLock { get; init; }
    public bool? RevokeLimitsInternet { get; init; }
    /// <summary>Null inherits the global setting; zero explicitly disables the time limit.</summary>
    public int? LimitMinutes { get; init; }
    /// <summary>Null keeps the usual untimed switch and the requested number of minutes.</summary>
    public int? LocalNetworkMinutes { get; init; }
    public int? InternetMinutes { get; init; }

    public static readonly PermissionProfile Empty = new();

    public bool IsDefault => this == Empty;

    public int? NetworkMinutes(Pane pane) => pane switch
    {
        Pane.Network => LocalNetworkMinutes,
        Pane.Internet => InternetMinutes,
        _ => null,
    };

    /// <summary>Clamps non-zero timers into [1, <see cref="AccessRequest.MaxMinutes"/>] so an
    /// invalid value never turns a timed switch into ongoing access.</summary>
    public PermissionProfile Validated()
    {
        static int Clamp(int minutes) => Math.Clamp(minutes, 1, AccessRequest.MaxMinutes);
        return this with
        {
            LimitMinutes = LimitMinutes is { } limit && limit != 0 ? Clamp(limit) : LimitMinutes,
            LocalNetworkMinutes = LocalNetworkMinutes is { } local ? Clamp(local) : null,
            InternetMinutes = InternetMinutes is { } internet ? Clamp(internet) : null,
        };
    }
}

public sealed record SavedProfile
{
    public PermissionProfile Choices { get; init; } = PermissionProfile.Empty;
    public DateTimeOffset? LimitStart { get; init; }
}

public sealed record AccessLimit(int Minutes, DateTimeOffset Start)
{
    public DateTimeOffset Deadline(DateTimeOffset since) =>
        (since > Start ? since : Start).AddMinutes(Minutes);
}

public abstract record RevocationTrigger
{
    public sealed record Manual : RevocationTrigger;
    public sealed record Close : RevocationTrigger;
    public sealed record Quit(string Vendor, Client QuittingClient) : RevocationTrigger;
    public sealed record Lock : RevocationTrigger;

    public static readonly RevocationTrigger ManualTrigger = new Manual();
    public static readonly RevocationTrigger CloseTrigger = new Close();
    public static readonly RevocationTrigger LockTrigger = new Lock();
}

public abstract record NetworkDuration
{
    public sealed record Timed(int Minutes) : NetworkDuration;
    public sealed record Ongoing : NetworkDuration;

    public static readonly NetworkDuration OngoingDuration = new Ongoing();
}
