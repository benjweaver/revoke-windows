using System.Text.Json;
using Xunit;

namespace Revoke.Core.Tests;

public class PermissionProfileTests
{
    static readonly DateTimeOffset Start = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);
    static readonly Client App = Client.Package("Claude_pzs8sxrjxfjjc");
    static readonly Client Helper = Client.FromPath(@"C:\Users\dev\AppData\Local\Programs\Other\helper.exe");
    static readonly Client Cli = Client.Cli("cli:codex");

    [Fact]
    public void DefaultsInheritGlobalSettingsAndResetCleanly()
    {
        var settings = new Settings
        {
            RevokeOnClose = false,
            RevokeOnQuit = true,
            RevokeOnLock = true,
            RevokeLimitsInternet = true,
            RevokeAfterLimit = true,
            LimitMinutes = 60,
        };

        Assert.False(settings.ShouldRevoke(App, "Anthropic, PBC", RevocationTrigger.CloseTrigger));
        Assert.True(settings.ShouldRevoke(App, "Anthropic, PBC", new RevocationTrigger.Quit("anthropic", App)));
        Assert.True(settings.ShouldRevoke(App, "Anthropic, PBC", RevocationTrigger.LockTrigger));
        Assert.True(settings.LimitsInternetOnRevoke(App.Key));
        Assert.Equal(60, settings.TimeLimit(App, "Anthropic, PBC")?.Minutes);
        Assert.Empty(settings.ProfiledClients);
    }

    [Fact]
    public void OverridesApplyPerAppWithoutAffectingOtherApps()
    {
        var settings = new Settings
        {
            Added = [Helper.Key],
            RevokeOnClose = true,
            RevokeOnQuit = false,
            RevokeOnLock = false,
            RevokeLimitsInternet = false,
            RevokeAfterLimit = true,
            LimitMinutes = 240,
        };

        var custom = new PermissionProfile
        {
            RevokeOnClose = false,
            RevokeOnQuit = true,
            RevokeOnLock = true,
            RevokeLimitsInternet = true,
            LimitMinutes = 5,
            LocalNetworkMinutes = 10,
            InternetMinutes = 15,
        };
        settings.SetProfile(custom, App.Key, Start);

        Assert.False(settings.ShouldRevoke(App, "Anthropic, PBC", RevocationTrigger.CloseTrigger));
        Assert.True(settings.ShouldRevoke(App, "Anthropic, PBC", new RevocationTrigger.Quit("anthropic", App)));
        Assert.True(settings.ShouldRevoke(App, "Anthropic, PBC", RevocationTrigger.LockTrigger));
        Assert.True(settings.LimitsInternetOnRevoke(App.Key));
        var limit = settings.TimeLimit(App, "Anthropic, PBC");
        Assert.NotNull(limit);
        Assert.Equal(Start.AddMinutes(5), limit.Deadline(DateTimeOffset.MinValue));
        Assert.Equal(Start.AddMinutes(25), limit.Deadline(Start.AddMinutes(20)));
        Assert.Equal(10, settings.Profile(App.Key).NetworkMinutes(Pane.Network));
        Assert.Equal(15, settings.Profile(App.Key).NetworkMinutes(Pane.Internet));
        Assert.Null(settings.Profile(App.Key).NetworkMinutes(Pane.Screen));

        // Another app keeps the global defaults.
        Assert.True(settings.ShouldRevoke(Helper, "Other", RevocationTrigger.CloseTrigger));
        Assert.False(settings.ShouldRevoke(Helper, "Other", RevocationTrigger.LockTrigger));
        Assert.False(settings.LimitsInternetOnRevoke(Helper.Key));
        Assert.Equal(240, settings.TimeLimit(Helper, "Other")?.Minutes);
    }

    [Fact]
    public void ExplicitZeroLimitTurnsOffGlobalTimeLimitForOneApp()
    {
        var settings = new Settings
        {
            Added = [Helper.Key],
            RevokeAfterLimit = true,
            LimitMinutes = 30,
        };
        settings.SetProfile(new PermissionProfile { LimitMinutes = 0 }, App.Key, Start);

        Assert.True(settings.HasTimeLimits);
        Assert.Null(settings.TimeLimit(App, "Anthropic, PBC"));
        Assert.Equal(30, settings.TimeLimit(Helper, "Other")?.Minutes);
    }

    [Fact]
    public void ChangingOrClearingALimitStartsAFreshInterval()
    {
        var settings = new Settings { LimitStart = Start };
        settings.SetRevokeAfterLimit(true);
        settings.LimitStart = Start;
        settings.SetProfile(new PermissionProfile { LimitMinutes = 15 }, App.Key, Start.AddMinutes(10));
        Assert.Equal(new AccessLimit(15, Start.AddMinutes(10)), settings.TimeLimit(App, "Anthropic, PBC"));

        settings.SetProfile(new PermissionProfile { LimitMinutes = 30 }, App.Key, Start.AddMinutes(20));
        Assert.Equal(new AccessLimit(30, Start.AddMinutes(20)), settings.TimeLimit(App, "Anthropic, PBC"));

        settings.SetProfile(PermissionProfile.Empty, App.Key, Start.AddMinutes(25));
        Assert.Empty(settings.ProfiledClients);
        Assert.Equal(new AccessLimit(30, Start.AddMinutes(25)), settings.TimeLimit(App, "Anthropic, PBC"));

        settings.SetRevokeAfterLimit(false);
        Assert.Null(settings.TimeLimit(App, "Anthropic, PBC"));
    }

    [Fact]
    public void RequestMinutesUsesShortestApplicableDurationAndNeverIncreases()
    {
        var settings = new Settings();
        settings.SetProfile(new PermissionProfile { LocalNetworkMinutes = 30, InternetMinutes = 5 }, App.Key, Start);
        settings.SetProfile(new PermissionProfile { LocalNetworkMinutes = 15 }, Helper.Key, Start);

        Assert.Equal(15, settings.RequestMinutes(60, [Helper.Key, App.Key], Pane.Network));
        Assert.Equal(5, settings.RequestMinutes(60, [Helper.Key, App.Key], Pane.Internet));
        Assert.Equal(3, settings.RequestMinutes(3, [Helper.Key, App.Key], Pane.Internet));
        Assert.Equal(60, settings.RequestMinutes(60, [Helper.Key], Pane.Internet));
        Assert.Equal(30, settings.RequestMinutes(60, [App.Key], Pane.Network));
    }

    [Fact]
    public void InvalidTimersClampAndPersistCleanly()
    {
        var settings = new Settings();
        settings.SetProfile(new PermissionProfile
        {
            LimitMinutes = int.MaxValue,
            LocalNetworkMinutes = -5,
            InternetMinutes = 0,
        }, App.Key, Start);

        var json = JsonSerializer.Serialize(settings);
        var restored = JsonSerializer.Deserialize<Settings>(json)!;
        restored.RepairAfterLoad();

        Assert.Equal(AccessRequest.MaxMinutes, restored.TimeLimit(App, "Anthropic, PBC")?.Minutes);
        Assert.Equal(1, restored.Profile(App.Key).LocalNetworkMinutes);
        Assert.Equal(1, restored.Profile(App.Key).InternetMinutes);
    }

    [Fact]
    public void StandaloneCliSavesProfilesAndIgnoresDesktopAppQuit()
    {
        var settings = new Settings();
        settings.SetProfile(new PermissionProfile
        {
            RevokeOnQuit = true,
            RevokeOnLock = true,
            LimitMinutes = 15,
            LocalNetworkMinutes = 5,
        }, Cli.Key, Start);

        var json = JsonSerializer.Serialize(settings);
        var restored = JsonSerializer.Deserialize<Settings>(json)!;
        restored.RepairAfterLoad();

        Assert.Contains(Cli, restored.ProfiledClients);
        Assert.Equal(new AccessLimit(15, Start), restored.TimeLimit(Cli, "OpenAI OpCo, LLC"));
        Assert.True(restored.ShouldRevoke(Cli, "OpenAI OpCo, LLC", RevocationTrigger.LockTrigger));
        Assert.True(restored.ShouldRevoke(Cli, "OpenAI OpCo, LLC", RevocationTrigger.ManualTrigger));
        Assert.False(restored.ShouldRevoke(Cli, "OpenAI OpCo, LLC", new RevocationTrigger.Quit("openai", App)));
    }
}
