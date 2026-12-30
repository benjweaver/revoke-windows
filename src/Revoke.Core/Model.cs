using System.Diagnostics;

namespace Revoke.Core;

/// <summary>A column in the panel.</summary>
public enum Pane { Running, Startup, Service, Links, Screen, Camera, Microphone, Location, Network, Internet }

/// <param name="On">Orange: the app can do this now.</param>
/// <param name="InUse">Doing it this moment (camera, microphone, location, screen capture).</param>
/// <param name="Enabled">Whether the switch does anything. Off for things Windows doesn't let
/// one app change, like a desktop program's camera access.</param>
/// <param name="NeedsAdmin">Switching it raises the admin prompt.</param>
/// <param name="Stale">Revoke blocked it, but the app has updated since and the block no longer
/// covers the new version.</param>
/// <param name="Caution">Off in a way that can break the app, like a service Revoke keeps stopped.</param>
/// <param name="Active">For a switch that says whether something may run, whether it's running
/// right now; null where that doesn't apply.</param>
/// <param name="Until">On only for now, because the person said yes when the app asked: when
/// Revoke takes it back.</param>
public sealed record Cell(bool On, bool InUse, bool Enabled, bool NeedsAdmin, bool Stale, string Help,
    bool Caution = false, bool? Active = null, DateTimeOffset? Until = null);

/// <param name="Icon">The app's logo files, for packaged apps.</param>
/// <param name="Deadline">When the time limit will stop it.</param>
/// <param name="Role">A line under the name for apps whose name alone doesn't say what they are.</param>
public sealed record Row(
    Client Client,
    string Name,
    string Publisher,
    AppLogo? Icon,
    bool Watched,
    IReadOnlyDictionary<Pane, Cell> Cells,
    int Processes,
    bool HasWindow,
    IReadOnlyList<string> Services,
    IReadOnlyList<string> Helpers,
    DateTimeOffset? Deadline,
    int RunningServices = 0,
    string? Role = null)
{
    public bool IsOn(Pane pane) => Cells.TryGetValue(pane, out var cell) && cell.On;
}

/// <param name="Exposed">The tray lock opens: a watched app is running, or can capture the
/// screen, unless the settings say only running counts.</param>
public sealed record Snapshot(IReadOnlyList<Row> Watched, IReadOnlyList<Row> Others, bool CanReadFirewall, string Status, bool Exposed)
{
    public static readonly Snapshot Empty = new([], [], true, "Reading…", false);

    public IEnumerable<Row> AllRows => Watched.Concat(Others);
}

public sealed record Activity(DateTimeOffset At, string Text, bool IsError)
{
    public static Activity Now(string text, bool isError = false) => new(DateTimeOffset.Now, text, isError);
}

public sealed record KnownApp(Client Client, string Name, string Publisher, bool Watched, AppLogo? Icon, string? Role = null, bool HasCustomProfile = false);

/// <summary>What every source says right now, gathered into one row per app, and
/// everything that revokes access. Not thread-safe: one caller at a time.</summary>
public sealed class Model
{
    public static readonly Pane[] AllPanes = Enum.GetValues<Pane>();
    public static readonly Pane[] AllAccessPanes = AllPanes;

    /// <summary>What automatic revocations take away: everything that needs no admin prompt.
    /// Links too, so nothing can open an app that was stopped while nobody's looking.</summary>
    static readonly Pane[] Automatic = [Pane.Running, Pane.Startup, Pane.Links, Pane.Screen, Pane.Camera, Pane.Microphone, Pane.Location];

    /// <summary>What quitting an app takes away: the same, except stopping what's still
    /// running, like a Claude Code session in a terminal that the person left open.</summary>
    static readonly Pane[] OnQuit = [Pane.Startup, Pane.Links, Pane.Screen, Pane.Camera, Pane.Microphone, Pane.Location];

    /// <summary>Facts about a client gathered from every source.</summary>
    sealed class Facts
    {
        public string? Name;
        public string? Publisher;
        public Package? Package;
        public List<Proc> Procs = [];
        public Dictionary<Capability, ConsentEntry> Consent = [];
        public List<StartupEntry> Startup = [];
        public List<Service> Services = [];
        public List<LinkHandler> Links = [];
        public List<FirewallRule> Inbound = [];
        public List<FirewallRule> Blocks = [];
        public List<FirewallRule> InternetBlocks = [];
        /// <summary>Programs that belong to the client, for firewall rules.</summary>
        public HashSet<string> Programs = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Watched programs this app started, which show in its row rather than their own.</summary>
        public List<Client> Helpers = [];
        public Client? HelperOf;
        public bool InstalledCli;
    }

    /// <summary>Per-client memory between ticks, for the automatic revocations.</summary>
    internal sealed class Watch
    {
        bool hadWindow;
        int windowlessTicks;

        /// <summary>Reports a close once, including a complete exit. Two ticks without a
        /// window avoid stopping an app while it replaces a window.</summary>
        internal bool Closed(bool running, bool hasWindow)
        {
            if (running && hasWindow)
            {
                hadWindow = true;
                windowlessTicks = 0;
                return false;
            }
            if (!hadWindow) return false;
            if (running && ++windowlessTicks < 2) return false;
            hadWindow = false;
            windowlessTicks = 0;
            return true;
        }
        /// <summary>Running last tick, and whether it had a window open since it started, so
        /// an app quitting can be told from a helper that ends.</summary>
        public bool WasRunning;
        public bool Opened;
        /// <summary>Everything the client was running last tick, and what those started, so
        /// helpers it leaves behind when it quits can be stopped too.</summary>
        public List<Proc> Tree = [];
        /// <summary>Its publisher, and whether closing it revokes, as of its last tick with
        /// a row: an app with nothing but its processes has no row once it quits.</summary>
        public string Publisher = "";
        public bool Closes;
    }


    public Settings Settings { get; }
    public Snapshot Snapshot { get; private set; } = Snapshot.Empty;

    /// <summary>The last thing Revoke did, for the panel. Each one goes in the log too.</summary>
    public Activity? LastActivity
    {
        get => lastActivity;
        private set
        {
            lastActivity = value;
            if (value is { Text.Length: > 0 }) Log.Write(value.IsError ? $"Failed: {value.Text}" : value.Text);
        }
    }
    Activity? lastActivity;

    List<Package> packages = [];
    List<Service> services = [];
    Dictionary<string, CliInstall> installedClis = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The apps this user's scheduled tasks start, read with packages and services.</summary>
    List<StartupEntry> scheduled = [];
    DateTime packagesRead = DateTime.MinValue;
    readonly Dictionary<string, string?> signers = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, string?> descriptions = new(StringComparer.OrdinalIgnoreCase);
    SortedDictionary<Client, Facts> facts = [];
    List<Proc> procs = [];
    HashSet<uint> windows = [];
    List<LinkHandler> links = [];
    List<FirewallRule>? rules;
    readonly RegistryWatch linkChanges = Links.Watch();
    readonly RegistryWatch ruleChanges = Firewall.Watch();
    /// <summary>Revoke changed links itself, so they're read again without waiting for Windows to say.</summary>
    bool linksWritten;
    /// <summary>Whether the programs links and firewall rules name exist, and the client each
    /// program belongs to, until the next minute's read.</summary>
    readonly Dictionary<string, bool> programsExist = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, Client> clientsByPath = new(StringComparer.Ordinal);
    readonly Dictionary<Client, Watch> watches = [];
    /// <summary>When to try again to take back access whose time ran out but that couldn't be.</summary>
    readonly Dictionary<(Client Client, Pane Pane), DateTimeOffset> allowanceRetry = [];
    readonly Dictionary<Client, DateTimeOffset> limitRetry = [];
    readonly Dictionary<(Client Client, Pane Pane), DateTimeOffset> firewallRepairRetry = [];
    readonly uint self = (uint)Environment.ProcessId;
    DateTimeOffset tasksRetry = DateTimeOffset.MinValue;
    static readonly string WindowsFolder = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    public Model(Settings? settings = null)
    {
        Settings = settings ?? Settings.Load();
        Refresh(force: true);
    }

    // Reading

    /// <summary>Reads everything again. Packages and services change rarely and are read at
    /// most once a minute unless forced, and packages only when one was installed, updated,
    /// or removed. Links and firewall rules are read when Windows says they changed.</summary>
    public void Refresh(bool force = false)
    {
        if (force || DateTime.UtcNow - packagesRead > TimeSpan.FromMinutes(1))
        {
            if (force || !Packages.FullNames().SetEquals(packages.Select(p => p.FullName))) packages = Packages.Installed();
            services = Services.Read();
            installedClis = AgentCli.All.ToDictionary(c => c.Id, c => AgentCli.ScanInstalled(c.Id), StringComparer.OrdinalIgnoreCase);
            scheduled = [.. Startup.ReadScheduled(), .. Startup.ReadShortcuts()];
            programsExist.Clear();
            clientsByPath.Clear();
            packagesRead = DateTime.UtcNow;
        }
        services = Services.WithStatus(services);
        procs = Processes.List();
        windows = Processes.WithWindows();
        // Read on any change in Software\Classes, so an app registering its links again is
        // caught within a tick.
        if (linkChanges.Changed() || force || linksWritten)
        {
            links = Links.Read();
            linksWritten = false;
        }
        if (ruleChanges.Changed() || force) rules = Firewall.Read();

        var all = new SortedDictionary<Client, Facts>();
        Facts For(Client client) => all.TryGetValue(client, out var f) ? f : all[client] = new Facts();

        foreach (var package in packages)
        {
            var f = For(Client.Package(package.Family));
            f.Name = package.Name;
            f.Publisher = package.Publisher;
            f.Package = package;
            foreach (var exe in package.Executables) f.Programs.Add(Path.Combine(package.InstallPath, exe));
        }
        foreach (var cli in AgentCli.All)
        {
            if (!installedClis.TryGetValue(cli.Id, out var install) || install.PrimaryPath is null) continue;
            var f = For(Client.Cli(cli.Id));
            f.InstalledCli = true;
            f.Name = cli.Name;
            f.Programs.UnionWith(install.Executables);
        }
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var byPid = new Dictionary<uint, Proc>();
        foreach (var proc in procs) byPid.TryAdd(proc.Pid, proc);
        foreach (var proc in procs)
        {
            if (proc.Pid == self) continue;
            var client = ClientOf(proc, windowsDir);
            if (client is null) continue;
            // A program from a packaged app's folder, run without the package's identity
            // by a coding-agent CLI (the Codex CLI runs the node_repl.exe ChatGPT ships),
            // counts for the CLI that's running it, not for the app, which isn't open.
            if (client.Kind == ClientKind.Package && proc.Family is null
                && BorrowedBy(proc, byPid, parent => ClientOf(parent, windowsDir)) is { } borrower)
            {
                client = borrower;
            }
            var f = For(client);
            if (proc.Path is { } p && !AgentCli.IsSharedInterpreter(p)) f.Programs.Add(p);
            f.Procs.Add(proc);
        }
        var consent = Consent.Read();
        foreach (var (client, entries) in consent.Entries) For(CanonicalClient(client)).Consent = entries;
        foreach (var entry in Startup.Read(packages).Concat(scheduled)) For(CanonicalClient(entry.Client)).Startup.Add(entry);
        foreach (var service in services)
        {
            var f = For(CanonicalClient(service.Client));
            f.Programs.Add(service.Program);
            f.Services.Add(service);
        }
        foreach (var handler in links)
        {
            var f = For(CanonicalClient(handler.Client));
            if (handler.Program is { } program && ProgramExists(program)) f.Programs.Add(program);
            f.Links.Add(handler);
        }
        foreach (var rule in rules ?? [])
        {
            if (rule.RevokeClient is { } client)
            {
                For(CanonicalClient(client)).Blocks.Add(rule);
            }
            else if (rule.RevokeInternetClient is { } internetClient)
            {
                For(CanonicalClient(internetClient)).InternetBlocks.Add(rule);
            }
            else if (rule.Inbound && rule.Allow && rule.Program is { } program)
            {
                var f = For(ClientOf(program));
                if (ProgramExists(program) && !AgentCli.IsSharedInterpreter(program)) f.Programs.Add(program);
                f.Inbound.Add(rule);
            }
        }
        // Access that's on for now, or a saved profile, keeps its app listed so there's
        // something to take back or edit even after a desktop program or CLI quits.
        foreach (var key in Settings.NetworkAllowances.Keys
            .Union(Settings.InternetAllowances.Keys)
            .Union(Settings.Profiles.Where(p => !p.Value.Choices.IsDefault).Select(p => p.Key)))
        {
            if (Client.FromKey(key) is not { } parsed) continue;
            var client = CanonicalClient(parsed);
            if (client.Kind == ClientKind.Exe && Client.Expand(client.Id) is { Count: > 0 } programs)
                For(client).Programs.UnionWith(programs);
            else if (client.Kind == ClientKind.Cli && AgentCli.ById.ContainsKey(client.Key)
                && (all.ContainsKey(client) || (installedClis.TryGetValue(client.Key, out var cliInstall) && cliInstall.PrimaryPath is not null)))
                For(client);
        }
        // Rules Revoke switched off no longer show as active, but stay this client's.
        foreach (var (key, f) in all)
        {
            var ours = DisabledRuleIds(key, f);
            f.Inbound.RemoveAll(r => !r.Active && !ours.Contains(r.Id));
        }

        // Desktop programs and standalone CLIs get their name and developer from their files.
        foreach (var (client, f) in all)
        {
            if (f.Package is not null) continue;
            if (client.IsCli)
            {
                if (AgentCli.ById.TryGetValue(client.Key, out var cli)) f.Name = cli.Name;
                var cliPath = f.Procs.Select(p => p.Path).FirstOrDefault(p => p is not null && !AgentCli.IsSharedInterpreter(p))
                    ?? f.Programs.FirstOrDefault();
                if (cliPath is not null)
                {
                    if (!signers.TryGetValue(cliPath, out var pub)) signers[cliPath] = pub = Signer.Organization(cliPath);
                    f.Publisher = pub;
                }
                continue;
            }
            var path = f.Procs.Select(p => p.Path).FirstOrDefault(p => p is not null) ?? f.Programs.FirstOrDefault();
            if (path is null) continue;
            if (!signers.TryGetValue(path, out var publisher)) signers[path] = publisher = Signer.Organization(path);
            f.Publisher = publisher;
            f.Name = KnownName(path) ?? Description(path) ?? FallbackName(client);
        }
        FoldHelpers(all);
        blockedPrograms = Firewall.FullyBlockedPrograms((rules ?? []).Where(r => r.RevokeClient is not null));
        facts = all;
        Snapshot = Build(rules is not null, consent.GloballyOn);
    }

    HashSet<string> blockedPrograms = new(StringComparer.OrdinalIgnoreCase);

    bool ProgramExists(string path) =>
        programsExist.TryGetValue(path, out var exists) ? exists : programsExist[path] = File.Exists(path);

    Client? ClientOf(Proc proc, string windowsDir)
    {
        if (proc.Family is { } family) return Client.Package(family);
        if (proc.Path is not { } path) return null;
        if (AgentCli.CanonicalId(path, arguments: AgentCli.ParseCommandLine(proc.CommandLine)) is { } cliId)
            return Client.Cli(cliId);
        return path.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase) ? null : ClientOf(path);
    }

    /// <summary>The coding-agent CLI that started <paramref name="proc"/>, directly or
    /// through other programs, if one did. A parent ID only counts if the parent started
    /// first: Windows reuses process IDs.</summary>
    internal static Client? BorrowedBy(Proc proc, IReadOnlyDictionary<uint, Proc> byPid, Func<Proc, Client?> clientOf)
    {
        var current = proc;
        for (var depth = 0; depth < 32; depth++)
        {
            if (current.Parent == current.Pid || !byPid.TryGetValue(current.Parent, out var parent)
                || parent.Started == 0 || parent.Started > current.Started)
            {
                return null;
            }
            if (clientOf(parent) is { Kind: ClientKind.Cli } cli) return cli;
            current = parent;
        }
        return null;
    }

    Client ClientOf(string path) =>
        clientsByPath.TryGetValue(path, out var client) ? client
        : clientsByPath[path] = AgentCli.CanonicalId(path) is { } cliId ? Client.Cli(cliId) : Client.FromPath(path);

    static Client CanonicalClient(Client client) =>
        client.Kind == ClientKind.Exe && AgentCli.CanonicalId(client.Id) is { } cliId ? Client.Cli(cliId) : client;

    HashSet<string> DisabledRuleIds(Client client, Facts f)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in BlockKeys(client, f).Union(InternetBlockKeys(client, f)))
        {
            if (Settings.DisabledRules.TryGetValue(key, out var list)) ids.UnionWith(list);
        }
        return ids;
    }

    static List<string> BlockKeys(Client client, Facts f) =>
        f.Blocks.Select(r => r.RevokeClient?.Key).OfType<string>().Prepend(client.Key)
            .Distinct(StringComparer.Ordinal).ToList();

    static List<string> InternetBlockKeys(Client client, Facts f) =>
        f.InternetBlocks.Select(r => r.RevokeInternetClient?.Key).OfType<string>().Prepend(client.Key)
            .Distinct(StringComparer.Ordinal).ToList();

    /// <summary>
    /// Agents start helpers of their own (Codex runs node, node_repl and a code-mode
    /// host, all signed by OpenAI). A watched program whose every process was started by
    /// another watched app is that app's helper: it's stopped along with the app, so it
    /// shows in the app's row. Once the app quits, a helper still running gets its own row.
    /// </summary>
    void FoldHelpers(SortedDictionary<Client, Facts> all)
    {
        var watched = all.Where(kv => Settings.IsWatched(kv.Key, kv.Value.Publisher ?? "") && kv.Value.Procs.Count > 0).ToList();
        foreach (var (client, f) in watched)
        {
            if (client.Kind != ClientKind.Exe || f.Startup.Count > 0 || f.Services.Count > 0 || f.Links.Count > 0 || f.Inbound.Count > 0 || f.Blocks.Count > 0 || f.InternetBlocks.Count > 0
                || HasAllowance(client))
                continue;
            var pids = f.Procs.Select(p => p.Pid).ToHashSet();
            // The app furthest up the tree wins, so Codex's helpers fold into ChatGPT when ChatGPT started Codex.
            Client? owner = null;
            var ownerSize = -1;
            foreach (var (other, of) in watched)
            {
                if (other == client) continue;
                var below = Processes.Descendants(procs, of.Procs.Select(p => p.Pid).ToHashSet());
                if (pids.IsSubsetOf(below) && below.Count > ownerSize)
                {
                    owner = other;
                    ownerSize = below.Count;
                }
            }
            // Not below an app in the process tree, but a program inside its folder: an
            // app can start its own background program detached, with nothing left to
            // say what started it (Grok Build's agent host runs on the node.exe the app
            // ships, through a relay that exits). Unless the person chose to watch it apart.
            if (owner is null && !Settings.Added.Contains(client.Key))
            {
                owner = watched.Select(kv => kv.Key)
                    .Where(other => other != client && other.Kind == ClientKind.Exe && IsInside(client.Id, other.Id, SharedFolders))
                    .OrderByDescending(other => other.Id.Length)
                    .FirstOrDefault();
            }
            if (owner is null) continue;
            f.HelperOf = owner;
            all[owner].Helpers.Add(client);
        }
        // A helper's helpers belong to the top app too.
        foreach (var (_, f) in all)
        {
            while (f.HelperOf is { } up && all[up].HelperOf is { } top) f.HelperOf = top;
        }
        foreach (var (_, f) in all) f.Helpers.Clear();
        foreach (var (client, f) in all)
        {
            if (f.HelperOf is { } owner) all[owner].Helpers.Add(client);
        }
    }

    /// <summary>Folders many apps share, lowercase as a client's path is. A program in one
    /// isn't inside whichever app happens to sit beside it.</summary>
    static readonly HashSet<string> SharedFolders = new[]
    {
        Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.Desktop, Environment.SpecialFolder.MyDocuments,
        Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData,
        Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.ProgramFiles,
        Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.Windows, Environment.SpecialFolder.System,
    }
        .Select(Environment.GetFolderPath)
        .Where(folder => folder.Length > 0)
        .SelectMany(folder => new[] { folder, Path.Combine(folder, "Programs"), Path.Combine(folder, "Downloads"), Path.Combine(folder, "Temp") })
        .Select(folder => folder.TrimEnd('\\').ToLowerInvariant())
        .ToHashSet(StringComparer.Ordinal);

    /// <summary>Whether the program <paramref name="helper"/> names is in a folder inside the
    /// one <paramref name="app"/>'s program is in. Both are a client's lowercase path, where
    /// a version folder is a "*". Never when the app sits in a folder many apps share, or
    /// straight on a drive.</summary>
    internal static bool IsInside(string helper, string app, IReadOnlySet<string> sharedFolders)
    {
        var appFolder = FolderOf(app);
        var helperFolder = FolderOf(helper);
        if (appFolder.Count(c => c == '\\') < 1 || sharedFolders.Contains(appFolder)) return false;
        return helperFolder.Length > appFolder.Length && helperFolder.StartsWith(appFolder + "\\", StringComparison.Ordinal);

        static string FolderOf(string path) => path.LastIndexOf('\\') is var end and > 0 ? path[..end] : "";
    }

    /// <summary>Everything of an app's that's running: its own programs and its helpers',
    /// including a helper that isn't below it in the process tree.</summary>
    List<Proc> OwnProcs(Facts f) => f.Helpers.Count == 0 ? f.Procs
        : [.. f.Procs, .. f.Helpers.SelectMany(h => facts.GetValueOrDefault(h)?.Procs ?? [])];

    Snapshot Build(bool canReadFirewall, Dictionary<Capability, bool> globallyOn)
    {
        var watched = new List<Row>();
        var others = new List<Row>();
        foreach (var (client, f) in facts)
        {
            var isWatched = Settings.IsWatched(client, f.Publisher ?? "");
            var screenAllowed = f.Consent.TryGetValue(Capability.ScreenCapture, out var screen) && screen.Access == Access.Allowed && !screen.Shared;
            // Desktop programs that have only ever touched the shared switches, and aren't
            // running, have nothing left to revoke.
            var present = f.Package is not null || f.InstalledCli || f.Procs.Count > 0 || f.Startup.Count > 0 || f.Services.Count > 0
                || f.Links.Count > 0 || f.Inbound.Count > 0 || f.Blocks.Count > 0 || f.InternetBlocks.Count > 0
                || HasAllowance(client) || Settings.HasCustomProfile(client.Key);
            if (!present || !(isWatched || screenAllowed) || f.HelperOf is not null) continue;
            if (!isWatched && Settings.Hidden.Contains(client.Key)) continue;
            (isWatched ? watched : others).Add(MakeRow(client, f, isWatched, globallyOn));
        }
        watched.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        others.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        var running = watched.Where(r => r.IsOn(Pane.Running)).Select(r => r.Name).ToList();
        var capturing = watched.Where(r => r.IsOn(Pane.Screen)).Select(r => r.Name).ToList();
        var onForNow = watched.Where(r => r.Cells.Values.Any(c => c.Until is not null)).Select(r => r.Name).ToList();
        return new Snapshot(watched, others, canReadFirewall, Allowances.Status(running, capturing, onForNow),
            running.Count > 0 || (capturing.Count > 0 && !Settings.LockFollowsRunningOnly));
    }

    Row MakeRow(Client client, Facts f, bool watched, Dictionary<Capability, bool> globallyOn)
    {
        var name = f.Name ?? FallbackName(client);
        var packaged = f.Package is not null;
        var cells = new Dictionary<Pane, Cell>();

        // Running: anything of the app's running right now, its service included.
        var runningServices = f.Services.Where(s => s.Running).ToList();
        var running = f.Procs.Count > 0 || runningServices.Count > 0;
        var enabledItems = f.Startup.Where(e => e.Enabled).ToList();
        var enabledTasks = enabledItems.Select(e => e.Item).OfType<StartupItem.Scheduled>().ToList();
        string help;
        if (running)
        {
            var parts = new List<string>();
            if (f.Procs.Count > 0) parts.Add($"{f.Procs.Count} process{(f.Procs.Count == 1 ? "" : "es")}");
            if (runningServices.Count > 0) parts.Add($"the {List(runningServices.Select(s => s.Name))} service");
            help = $"{name} is running ({string.Join(" and ", parts)}). Switch off to stop it, everything it started, and its service.";
            if (runningServices.Count > 0)
                help += " The service can start again with Windows or when the app asks; switch Service off to keep it stopped.";
            if (enabledTasks.Count > 0)
                help += " A scheduled task can start it again; switch Startup off as well to keep it stopped.";
        }
        else
        {
            help = packaged ? $"{name} isn't running. Switch on to open it."
                : client.IsCli ? $"{name} isn't running. Start it from your terminal{(client.Key == "cli:t3" ? "" : " or T3 Code")}."
                : $"{name} isn't running.";
        }
        // Packaged services let any user stop them; others need admin.
        cells[Pane.Running] = new Cell(running, false, running || packaged, runningServices.Any(s => !s.Packaged), false, help);

        // Startup: opening at sign-in, as Task Manager's Startup apps list shows it, or
        // started in the background by a scheduled task, which that list leaves out.
        var opensAtSignIn = enabledItems.Count > 0;
        var tasks = f.Startup.Select(e => e.Item).OfType<StartupItem.Scheduled>().ToList();
        help = StartupHelp(name, f.Startup.Count, enabledItems.Count, tasks.Select(t => t.Name).ToList(), enabledTasks.Count);
        cells[Pane.Startup] = new Cell(opensAtSignIn, false, f.Startup.Count > 0,
            enabledItems.Any(e => MachineStartupOp(e.Item, false) is not null), false, help);

        // Service: whether a Windows service the app installed may run. Task Manager's
        // Startup apps list leaves these out. Off once switched off: Revoke stops it, and
        // keeps it stopped. (Whether it's running right now shows under Running.)
        var kept = f.Services.Where(s => Settings.KeepStopped.Contains(s.Name)).ToList();
        var serviceOn = f.Services.Any(s => !kept.Contains(s));
        var serviceNames = List(f.Services.Select(s => s.Name));
        if (f.Services.Count == 0)
        {
            help = $"{name} has no Windows service.";
        }
        else if (serviceOn)
        {
            var what = new List<string>();
            if (runningServices.Count > 0) what.Add("is running");
            what.Add(f.Services.Any(s => s.StartsWithWindows) ? "starts with Windows" : Settings.ServicesStartOnDemand ? "runs only while the app is open" : "starts only when an app starts it");
            var system = f.Services.Any(s => s.RunsAsSystem) ? ", which runs as SYSTEM," : "";
            help = $"{serviceNames}{system} {string.Join(" and ", what)}.{StartsOnDemand(f.Services)} Switch off to stop it and keep it stopped.";
        }
        else if (kept.Count > 0)
        {
            // How it would come back, from how Windows has it set up.
            var comesBack = kept.Any(s => s.StartsWithWindows)
                ? kept.Any(s => s.HasStartTrigger) ? "it still starts with Windows, and whenever an app asks for it," : "it still starts with Windows,"
                : kept.Any(s => s.HasStartTrigger) ? "Windows still starts it whenever an app asks for it," : null;
            help = kept.Any(s => s.Packaged) && comesBack is not null
                ? $"Revoke keeps {serviceNames} stopped. Windows only lets {name}'s installer change how it starts, so {comesBack} and Revoke stops it each time. Features of {name} that need it won't work. Switch on to let it run."
                : $"Revoke keeps {serviceNames} stopped. Features of {name} that need it won't work. Switch on to let it run.";
        }
        var serviceAdmin = f.Services.Any(s => !s.Packaged);
        cells[Pane.Service] = new Cell(serviceOn, false, f.Services.Count > 0, serviceAdmin, false, help,
            Caution: !serviceOn && kept.Count > 0,
            Active: f.Services.Count > 0 ? runningServices.Count > 0 : null);

        // Links: whether web pages, documents and other apps can open it with a link or a
        // file, which can carry a prompt for it, or Revoke stands in and asks first.
        var open = f.Links.Where(h => !h.Blocked).ToList();
        var ways = WaysToOpen(f);
        if (f.Links.Count == 0)
            help = $"Nothing else opens {name} with a link or a file.";
        else if (open.Count > 0)
            help = $"Web pages, documents, and other apps can open {name} with {ways}, which can carry instructions for it. Switch off to have Revoke ask you first, every time.";
        else
            help = $"Revoke asks you before {ways} open {name}, and shows what they carry. Switch on to let them open it directly.";
        cells[Pane.Links] = new Cell(open.Count > 0, false, f.Links.Count > 0, false, false, help);

        // Privacy switches
        foreach (var pane in new[] { Pane.Screen, Pane.Camera, Pane.Microphone, Pane.Location })
        {
            var capability = CapabilityOf(pane)!.Value;
            var entry = f.Consent.GetValueOrDefault(capability) ?? new ConsentEntry(Access.Unset, false, false, null);
            var global = globallyOn.GetValueOrDefault(capability, true);
            var what = Title(pane).ToLowerInvariant();
            if (!packaged)
            {
                cells[pane] = new Cell(false, entry.InUse, false, false, false, entry.InUse
                    ? $"{name} is using the {what} now. Windows has one switch for all desktop apps, so Revoke can't switch off {name} alone; stopping it ends the use."
                    : $"Windows has one {what} switch for all desktop apps, so this can only be changed for every desktop app at once, in Settings.");
                continue;
            }
            help = entry.Access switch
            {
                _ when entry.InUse => $"{name} is using the {what} now. Switch off to revoke it.",
                Access.Allowed when global => $"{name} has {what} access. Switch off to revoke it.",
                Access.Allowed => $"{name} is allowed, but {what} is switched off for all apps.",
                Access.Ask => $"Windows asks before {name} can use the {what}. Switch off to deny it outright, or on to open Settings.",
                Access.Denied => $"Off. Switching on opens Settings, where only you can grant {what} access.",
                _ => $"{name} hasn't asked for {what} access. Switching on opens Settings.",
            };
            cells[pane] = new Cell(entry.Access == Access.Allowed && global, entry.InUse, true, false, false, help);
        }

        // Local network: blocked once Revoke's rules cover every program, including the
        // helpers', whichever row added them.
        var activeInbound = f.Inbound.Where(r => r.Active).ToList();
        var programs = ProgramsOf(client, f);
        var covered = programs.Count(blockedPrograms.Contains);
        var blocked = f.Blocks.Count > 0 || (programs.Count > 0 && covered == programs.Count);
        var stale = blocked && (covered < programs.Count || activeInbound.Count > 0);
        var networkOn = activeInbound.Count > 0 || !blocked;
        var networkUntil = blocked ? null : AllowedUntil(client, Pane.Network);
        var localProfileMinutes = Settings.Profile(client.Key).LocalNetworkMinutes;
        if (stale)
            help = $"Revoke's local network block does not cover every program or inbound rule for {name} yet. Revoke will retry while its current admin helper runs. Switch off to retry now.";
        else if (programs.Count == 0 && !blocked && client.IsCli)
            help = $"Windows Firewall filters by executable path, so it can't block {name} while it runs inside a shared runtime without blocking every script that uses it.";
        else if (blocked && activeInbound.Count == 0)
            help = Helper.IsRunning && localProfileMinutes is { } localMins
                ? $"Revoke keeps {name} off your local network. Switch on for {Settings.Describe(localMins)} or choose Allow temporarily for another timer."
                : Helper.IsRunning
                    ? $"Revoke keeps {name} off your local network. Switch on to stop blocking it, or choose Allow temporarily for a timer."
                    : $"Revoke keeps {name} off your local network. Switch on to stop blocking it.";
        else if (activeInbound.Count > 0)
            help = $"Devices on your network can connect to {name} ({activeInbound.Count} firewall rule{(activeInbound.Count == 1 ? "" : "s")}). Switch off to close those and keep it off your local network.";
        else
            help = $"{name} can reach devices on your local network. Switch off to block it.";
        if (networkUntil is { } networkEnd)
            help = $"{name} has the local network until {networkEnd:t}, {Settings.Describe(Allowances.MinutesLeft(networkEnd, DateTimeOffset.Now))} from now. Then Revoke blocks it again. Change the time or choose Keep on above, or switch off to end it now.";
        cells[Pane.Network] = new Cell(networkOn || stale, false, programs.Count > 0 || blocked, true, stale, help, Until: networkUntil);

        // Internet: when off, keeps the app to its model's hosts and any added in Settings.
        var internetBlocked = f.InternetBlocks.Count > 0;
        var internetCovered = Firewall.FullyBlockedPrograms(f.InternetBlocks);
        var internetStale = internetBlocked && programs.Any(program => !internetCovered.Contains(program));
        var hosts = InternetHosts.ForClient(client, f.Publisher ?? "", Settings.ExtraInternetHosts);
        var limit = hosts.Count == 0
            ? $"block {name}'s public TCP and UDP connections except DNS"
            : $"limit {name}'s public TCP and UDP connections to the IP addresses resolved for {List(hosts)}, except DNS";
        var hostHint = hosts.Count == 0 ? " Add hosts in Settings if it needs any." : "";
        var internetProfileMinutes = Settings.Profile(client.Key).InternetMinutes;
        if (programs.Count == 0 && !internetBlocked && client.IsCli)
        {
            help = $"Windows Firewall filters by executable path, so it can't limit {name} while it runs inside a shared runtime without limiting every script that uses it.";
        }
        else if (internetBlocked)
        {
            var onAction = Helper.IsRunning && internetProfileMinutes is { } netMins
                ? $" Switch on for {Settings.Describe(netMins)} or choose Allow temporarily for another timer."
                : Helper.IsRunning
                    ? " Switch on to give it the whole internet again, or choose Allow temporarily for a timer."
                    : " Switch on to give it the whole internet again.";
            help = $"Revoke is set to {limit}.{hostHint}{onAction}"
                + (internetStale ? $" The limit does not cover every program {name} runs yet. Revoke will retry while its current admin helper runs. Switch off to retry now." : "");
        }
        else
        {
            help = $"{name} can reach anywhere on the internet. Switch off to {limit}.{hostHint} Your local network has its own switch.";
        }
        var internetUntil = internetBlocked ? null : AllowedUntil(client, Pane.Internet);
        if (internetUntil is { } internetEnd)
            help = $"{name} has the whole internet until {internetEnd:t}, {Settings.Describe(Allowances.MinutesLeft(internetEnd, DateTimeOffset.Now))} from now. Then Revoke will {limit}. Change the time or choose Keep on above, or switch off to end it now.";
        cells[Pane.Internet] = new Cell(!internetBlocked || internetStale, false, programs.Count > 0 || internetBlocked, true, internetStale, help, Until: internetUntil);

        var helpers = f.Helpers.Select(h => facts.GetValueOrDefault(h)?.Name ?? FallbackName(h)).Distinct().ToList();
        return new Row(client, name, f.Publisher ?? "", f.Package?.Logo, watched, cells,
            f.Procs.Count + f.Helpers.Sum(h => facts.GetValueOrDefault(h)?.Procs.Count ?? 0),
            f.Procs.Any(p => windows.Contains(p.Pid)), f.Services.Select(s => s.Name).ToList(), helpers, DeadlineOf(client, f), f.Services.Count(s => s.Running),
            RoleOf(client));
    }

    /// <summary>What the Startup switch says. A scheduled task starts an app with no window,
    /// at sign-in or on a timer, so it's named apart from opening at sign-in.</summary>
    internal static string StartupHelp(string name, int items, int enabled, IReadOnlyList<string> tasks, int enabledTasks)
    {
        if (items == 0) return $"{name} has no startup entry.";
        var task = tasks.Count == 1 ? $"a scheduled task ({tasks[0]})" : $"scheduled tasks ({List(tasks)})";
        if (enabledTasks > 0)
        {
            return enabled > enabledTasks
                ? $"{name} opens when you sign in, and Windows also starts it in the background with {task}. Switch off to stop both."
                : $"Windows starts {name} in the background with {task}, at sign-in or on a timer, even after it's stopped. Switch off to disable {(tasks.Count == 1 ? "the task" : "the tasks")}.";
        }
        if (enabled > 0) return $"{name} opens when you sign in. Switch off to stop that.";
        return tasks.Count == items
            ? $"{name}'s {(tasks.Count == 1 ? $"scheduled task ({tasks[0]}) is" : $"scheduled tasks ({List(tasks)}) are")} switched off. Switch on to let Windows start it in the background again."
            : $"{name} doesn't open when you sign in. Switch on to let it again.";
    }

    /// <summary>"claude:// links", "codex:// links and .csv and .skill files".</summary>
    static string WaysToOpen(Facts f)
    {
        var schemes = (f.Links.Any(h => !h.IsFile) ? f.Package?.Protocols ?? [] : [])
            .Concat(f.Links.Select(h => h.Scheme).OfType<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(s => $"{s}://")
            .ToList();
        var files = f.Links.Any(h => h.IsFile) ? f.Package?.FileTypes ?? [] : [];
        var parts = new List<string>();
        if (schemes.Count > 0) parts.Add($"{List(schemes)} links");
        else if (f.Links.Any(h => !h.IsFile)) parts.Add("links");
        if (files.Count > 0) parts.Add($"{List(files)} files");
        else if (f.Links.Any(h => h.IsFile)) parts.Add("files");
        return string.Join(" and ", parts);
    }

    /// <summary>The programs a client's firewall rules should cover: the ones it has run,
    /// declares, or has rules for, that exist now. For a desktop program that updates
    /// into new folders, every version that's there.</summary>
    List<string> ProgramsOf(Client client, Facts f) =>
        ProgramsOf(client, f.Programs, f.Helpers);

    internal static List<string> ProgramsOf(Client client, IEnumerable<string> packagePrograms, IEnumerable<Client> helpers)
    {
        // Package identity comes from Windows, and a full-trust package can run a program
        // outside its WindowsApps folder. Known CLIs gather their dedicated executables.
        var programs = (client.Kind is ClientKind.Package or ClientKind.Cli ? packagePrograms : Client.Expand(client.Id))
            .Concat(helpers.SelectMany(h => Client.Expand(h.Id)));
        // Never a program that's part of Windows. A packaged app's processes include
        // Windows' own (RuntimeBroker.exe, dllhost.exe) running with the app's identity,
        // and a firewall rule names a program by its path, so it would cover every other
        // app's too.
        return programs
            .Where(Firewall.IsExecutable)
            .Where(path => !AgentCli.IsSharedInterpreter(path))
            .Where(path => !path.StartsWith(WindowsFolder + "\\", StringComparison.OrdinalIgnoreCase))
            .Where(File.Exists)
            .Select(Firewall.LongProgramPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Adds only missing rules for a block already in effect. Existing rules
    /// stay in place while an app's new programs are covered.</summary>
    internal static List<ElevatedOp> PlanFirewallRepair(Client client, string name, Pane pane,
        IReadOnlyList<string> programs, IReadOnlyList<FirewallRule> existing,
        IReadOnlyList<FirewallRule> inbound, string[] hosts)
    {
        var covered = Firewall.FullyBlockedPrograms(existing);
        var ops = pane == Pane.Network
            ? inbound.Where(rule => rule.Active).Select(rule => (ElevatedOp)new ElevatedOp.SetRuleEnabled(rule.Id, false)).ToList()
            : [];
        ops.AddRange(programs.Where(program => !covered.Contains(program))
            .Select(program => pane switch
            {
                Pane.Network => (ElevatedOp)new ElevatedOp.BlockLocalNetwork(client.Key, name, program),
                Pane.Internet => new ElevatedOp.BlockInternet(client.Key, name, program, hosts),
                _ => throw new ArgumentOutOfRangeException(nameof(pane)),
            }));
        return ops;
    }

    DateTimeOffset? DeadlineOf(Client client, Facts f)
    {
        if (Settings.TimeLimit(client, f.Publisher ?? "") is not { } limit) return null;
        var starts = f.Procs.Where(p => p.Started != 0).Select(p => p.Started).ToList();
        if (starts.Count == 0) return null;
        return limit.Deadline(Processes.Time(starts.Min()));
    }

    public Row? RowFor(Client client) => Snapshot.AllRows.FirstOrDefault(r => r.Client == client);

    public string DisplayName(Client client) => RowFor(client)?.Name ?? facts.GetValueOrDefault(client)?.Name ?? FallbackName(client);

    public Activity Note(string text, bool isError = false) => LastActivity = Activity.Now(text, isError);

    /// <summary>Apps the settings window can offer to watch: watched ones, profiled ones,
    /// apps with active rules or allowances, apps with windows open, and packaged apps with
    /// anything in the lists.</summary>
    public List<KnownApp> KnownApps() => facts
        .Where(kv =>
        {
            var (client, f) = (kv.Key, kv.Value);
            return Settings.IsWatched(client, f.Publisher ?? "") || Settings.Removed.Contains(client.Key)
                || Settings.HasCustomProfile(client.Key)
                || f.InstalledCli || f.Blocks.Count > 0 || f.InternetBlocks.Count > 0 || HasAllowance(client)
                || f.Procs.Any(p => windows.Contains(p.Pid))
                || (f.Package is not null && (f.Consent.Count > 0 || f.Startup.Count > 0 || f.Inbound.Count > 0));
        })
        .Select(kv => new KnownApp(kv.Key, kv.Value.Name ?? FallbackName(kv.Key), kv.Value.Publisher ?? "",
            Settings.IsWatched(kv.Key, kv.Value.Publisher ?? ""), kv.Value.Package?.Logo, RoleOf(kv.Key),
            Settings.HasCustomProfile(kv.Key.Key)))
        .OrderByDescending(a => a.Watched)
        .ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
        .ToList();

    public KnownApp? KnownAppFor(Client client)
    {
        var canonical = CanonicalClient(client);
        if (!facts.TryGetValue(canonical, out var f)) return null;
        return new KnownApp(canonical, f.Name ?? FallbackName(canonical), f.Publisher ?? "",
            Settings.IsWatched(canonical, f.Publisher ?? ""), f.Package?.Logo, RoleOf(canonical),
            Settings.HasCustomProfile(canonical.Key));
    }

    /// <summary>Apps hidden from the panel's list of other apps.</summary>
    public List<KnownApp> HiddenApps() => Settings.Hidden
        .Select(Client.FromKey).OfType<Client>()
        .Select(client => facts.GetValueOrDefault(client) is { } f
            ? new KnownApp(client, f.Name ?? FallbackName(client), f.Publisher ?? "", false, f.Package?.Logo)
            : new KnownApp(client, FallbackName(client), "", false, null))
        .OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
        .ToList();

    /// <summary>Hides an app from the panel's list of other apps, or shows it again. Its
    /// access isn't changed.</summary>
    public void SetHidden(Client client, bool hidden)
    {
        if (hidden) Settings.Hidden.Add(client.Key);
        else Settings.Hidden.Remove(client.Key);
        Settings.Save();
        Refresh();
    }

    public void SetWatched(Client client, bool watched)
    {
        Settings.SetWatched(client, facts.GetValueOrDefault(client)?.Publisher ?? "", watched);
        Settings.Save();
        Refresh();
    }

    // Changing access

    /// <summary>A switch in the panel. Granting a privacy switch opens Settings, where only
    /// the person can grant access, as on macOS.</summary>
    public Activity Set(Client client, Pane pane, bool on)
    {
        if (!on) return Revoke([client], [pane], null, allowAdmin: true);
        if (pane is Pane.Network or Pane.Internet && Helper.IsRunning
            && Settings.Profile(client.Key).NetworkMinutes(pane) is { } minutes
            && IsHeldBack(client, pane))
        {
            return SetTimer(client, pane, new NetworkDuration.Timed(minutes));
        }
        string text;
        var isError = false;
        try
        {
            text = Grant(client, pane);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            text = $"Couldn't switch on {Title(pane).ToLowerInvariant()} for {DisplayName(client)}: {e.Message}";
            isError = true;
        }
        Refresh(force: true);
        return LastActivity = Activity.Now(text, isError);
    }

    string Grant(Client client, Pane pane)
    {
        var name = DisplayName(client);
        var f = facts.GetValueOrDefault(client) ?? throw new InvalidOperationException("Revoke can't find it any more.");
        switch (pane)
        {
            case Pane.Running:
                var package = f.Package ?? throw new InvalidOperationException("Only packaged apps can be opened from here.");
                var app = package.Apps.FirstOrDefault() ?? throw new InvalidOperationException("It has no app to open.");
                Open($@"shell:AppsFolder\{package.Family}!{app}");
                return $"Opened {name}";

            case Pane.Startup:
                if (Settings.KeepTasksOff.Remove(client.Key)) Settings.Save();
                var ops = new List<ElevatedOp>();
                foreach (var entry in f.Startup)
                {
                    if (MachineStartupOp(entry.Item, true) is { } op) ops.Add(op);
                    else Startup.Set(entry.Item, true);
                }
                if (Elevated.Run(ops) is { } error) throw new InvalidOperationException(error);
                return f.Startup.All(e => e.Item is StartupItem.Scheduled)
                    ? $"{name}'s scheduled task can start it again"
                    : $"{name} opens when you sign in again";

            case Pane.Service:
                foreach (var service in f.Services) Settings.KeepStopped.Remove(service.Name);
                Settings.Save();
                // Back to how each started before Revoke changed it, where Revoke can change
                // that at all (not packaged services), unless they're meant to start on demand.
                var starts = f.Services
                    .Where(s => !s.Packaged && !Settings.ServicesStartOnDemand
                        && Settings.ServiceStarts.TryGetValue(s.Name, out var start) && start != s.Start)
                    .Select(s => (ElevatedOp)new ElevatedOp.SetServiceStart(s.Name, Settings.ServiceStarts[s.Name]))
                    .ToList();
                if (Elevated.Run(starts) is { } failure) throw new InvalidOperationException(failure);
                foreach (var service in f.Services) Settings.ServiceStarts.Remove(service.Name);
                Settings.Save();
                // Start what any user may start; the rest starts with Windows, or when the app asks.
                var started = f.Services.Where(s => s.StartsWithWindows || s.Packaged).Count(s => Services.TrySet(s.Name, running: true));
                return started > 0 ? $"Started {List(f.Services.Select(s => s.Name))}" : $"{List(f.Services.Select(s => s.Name))} can run again";

            case Pane.Links:
                Settings.BlockLinks.Remove(client.Key);
                Settings.Save();
                foreach (var handler in f.Links) Links.Unblock(handler);
                return $"{name} opens from links and files again";

            case Pane.Network:
                // A previous failed restore may already have removed deleted IDs
                // from the helper's history. Don't send those stale IDs again.
                var existingRules = (Firewall.Read() ?? throw new InvalidOperationException("Couldn't read firewall rules."))
                    .Select(r => r.Id).ToHashSet();
                var blockKeys = BlockKeys(client, f);
                var restore = blockKeys.Select(key => (ElevatedOp)new ElevatedOp.RemoveBlocks(key)).ToList();
                var disabledIds = blockKeys.SelectMany(key => Settings.DisabledRules.GetValueOrDefault(key) ?? [])
                    .Distinct(StringComparer.OrdinalIgnoreCase);
                restore.AddRange(disabledIds.Where(existingRules.Contains).Select(id => new ElevatedOp.SetRuleEnabled(id, true)));
                if (Elevated.Run(restore) is { } failed) throw new InvalidOperationException(failed);
                Settings.NetworkAllowances.Remove(client.Key);
                foreach (var key in blockKeys) Settings.DisabledRules.Remove(key);
                Settings.Save();
                return $"Stopped blocking the local network for {name}";

            case Pane.Internet:
                var internetKeys = InternetBlockKeys(client, f);
                if (Elevated.Run(internetKeys.Select(key => (ElevatedOp)new ElevatedOp.RemoveInternetBlocks(key)).ToList()) is { } internetFailed)
                    throw new InvalidOperationException(internetFailed);
                if (Settings.InternetAllowances.Remove(client.Key)) Settings.Save();
                return $"Stopped limiting the internet for {name}";

            default:
                Open(Consent.SettingsUri(CapabilityOf(pane)!.Value));
                return $"Opened Settings to grant {Title(pane).ToLowerInvariant()} access";
        }
    }

    // Access that's on for now

    Dictionary<string, DateTimeOffset> AllowancesFor(Pane pane) =>
        pane == Pane.Network ? Settings.NetworkAllowances : Settings.InternetAllowances;

    bool HasAllowance(Client client) =>
        Settings.NetworkAllowances.ContainsKey(client.Key) || Settings.InternetAllowances.ContainsKey(client.Key);

    DateTimeOffset? AllowedUntil(Client client, Pane pane) =>
        AllowancesFor(pane).TryGetValue(client.Key, out var end) && end > DateTimeOffset.Now ? end : null;

    /// <summary>Whether Revoke's rules hold this access back, for a row or a helper in one.</summary>
    public bool IsHeldBack(Client client, Pane pane) => facts.GetValueOrDefault(client) is { } f
        && (pane == Pane.Network ? f.Blocks : f.InternetBlocks).Any(r => r is { Active: true, Allow: false, Inbound: false });

    public List<Client> HeldClients(IReadOnlyList<Client> clients, Pane pane) =>
        pane switch
        {
            Pane.Network => clients.Where(IsLocalNetworkBlocked).Distinct().ToList(),
            Pane.Internet => clients.Where(IsInternetLimited).Distinct().ToList(),
            _ => [],
        };

    /// <summary>Forgets access given for a while once Revoke's rules are back. Until they are,
    /// it stays, so its deadline is still kept if a change failed.</summary>
    void ForgetEndedAllowances(IEnumerable<Client> clients)
    {
        var changed = false;
        foreach (var client in clients)
        {
            foreach (var pane in new[] { Pane.Network, Pane.Internet })
            {
                if (!AllowancesFor(pane).ContainsKey(client.Key) || !IsHeldBack(client, pane)) continue;
                AllowancesFor(pane).Remove(client.Key);
                allowanceRetry.Remove((client, pane));
                changed = true;
            }
        }
        if (!changed) return;
        try { Settings.Save(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Log.Write($"Couldn't save settings: {e.Message}"); }
    }

    /// <summary>Takes back access whose time is up. A failure is tried again in five minutes.</summary>
    internal Activity? EndExpired(Pane pane, DateTimeOffset now)
    {
        var allowances = AllowancesFor(pane);
        var expired = allowances.Where(kv => kv.Value <= now).Select(kv => (kv.Key, Client: Client.FromKey(kv.Key))).ToList();
        // An app that's gone has nothing to take back.
        var gone = expired.Where(e => e.Client is null || !facts.ContainsKey(e.Client)).ToList();
        foreach (var (key, _) in gone) allowances.Remove(key);
        if (gone.Count > 0)
        {
            try { Settings.Save(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Log.Write($"Couldn't save settings: {e.Message}"); }
        }
        var due = expired.Except(gone).Select(e => e.Client!)
            .Where(c => !allowanceRetry.TryGetValue((c, pane), out var retry) || retry <= now).ToList();
        if (due.Count == 0) return null;
        foreach (var client in due) allowanceRetry[(client, pane)] = now.AddMinutes(5);
        return Revoke(due, [pane], "its temporary access ran out", allowAdmin: false);
    }

    /// <summary>What an automatic revocation takes from an app beyond its own list: access
    /// given for a while, which doesn't outlast a revocation, and the internet if the
    /// settings say so. Both go through the helper, never a UAC prompt.</summary>
    internal static List<Pane> AlsoRevoked(bool networkForNow, bool internetForNow, bool limitsInternet, bool internetLimited)
    {
        var also = new List<Pane>();
        if (networkForNow) also.Add(Pane.Network);
        if (internetForNow || (limitsInternet && !internetLimited)) also.Add(Pane.Internet);
        return also;
    }

    /// <summary>Whether the app's local network access is currently blocked by Revoke.</summary>
    public bool IsLocalNetworkBlocked(Client client) => RowFor(client)?.IsOn(Pane.Network) == false || IsHeldBack(client, Pane.Network);

    /// <summary>Whether the app's internet access is currently limited by Revoke.</summary>
    public bool IsInternetLimited(Client client) =>
        facts.GetValueOrDefault(client)?.InternetBlocks.Any(r => r.Active && !r.Allow && !r.Inbound) == true;

    /// <summary>Starts, changes, or clears a network timer. Passing <paramref name="replacing"/>
    /// updates an active timer in place without re-blocking, after verifying the deadline still
    /// matches what the panel showed.</summary>
    public Activity SetTimer(Client client, Pane pane, NetworkDuration duration, DateTimeOffset? replacing = null)
    {
        if (pane is not (Pane.Network or Pane.Internet))
            return LastActivity = Activity.Now("Timers apply only to local network and internet access.", isError: true);

        Refresh(force: true);
        var name = DisplayName(client);
        if (replacing is { } expected)
        {
            var now = DateTimeOffset.Now;
            var allowances = AllowancesFor(pane);
            DateTimeOffset? current = allowances.TryGetValue(client.Key, out var cur) ? cur : null;
            if (!Allowances.Matches(current, expected, now) || IsHeldBack(client, pane))
                return LastActivity = Activity.Now($"Couldn't confirm the timer for {name}. Check the switch again.", isError: true);

            if (duration is NetworkDuration.Timed timed)
            {
                if (!Helper.IsRunning)
                    return LastActivity = Activity.Now($"Start the admin helper to change the timer for {name}.", isError: true);
                var clamped = Math.Clamp(timed.Minutes, 1, AccessRequest.MaxMinutes);
                allowances[client.Key] = now.AddMinutes(clamped);
                allowanceRetry.Remove((client, pane));
                try { Settings.Save(); }
                catch (IOException e) { return LastActivity = Activity.Now($"Couldn't save the timer for {name}: {e.Message}", isError: true); }
                Refresh(force: true);
                return LastActivity = Activity.Now($"Updated {Title(pane).ToLowerInvariant()} timer for {name} to {Settings.Describe(clamped)}");
            }

            allowances.Remove(client.Key);
            allowanceRetry.Remove((client, pane));
            try { Settings.Save(); }
            catch (IOException e) { return LastActivity = Activity.Now($"Couldn't save settings for {name}: {e.Message}", isError: true); }
            Refresh(force: true);
            return LastActivity = Activity.Now($"Keeping {Title(pane).ToLowerInvariant()} on for {name} without a timer");
        }

        if (duration is not NetworkDuration.Timed)
            return LastActivity = Activity.Now("Nothing to time");
        if (!Helper.IsRunning)
            return LastActivity = Activity.Now($"Start the admin helper to set a timer for {name}.", isError: true);
        if (!IsHeldBack(client, pane))
            return LastActivity = Activity.Now($"{name} isn't restricted for {Title(pane).ToLowerInvariant()}.");

        return AllowNetwork([client], pane, duration, name);
    }

    /// <summary>Lifts a local network or internet restriction for <paramref name="clients"/>,
    /// either for a timed duration (when the helper is running) or without a timer.</summary>
    public Activity AllowNetwork(IReadOnlyList<Client> clients, Pane pane, NetworkDuration duration, string displayName)
    {
        if (pane is not (Pane.Network or Pane.Internet))
            return LastActivity = Activity.Now("Invalid network permission.", isError: true);

        Refresh(force: true);
        var held = HeldClients(clients, pane);
        var ops = new List<ElevatedOp>();
        var keysByClient = new Dictionary<Client, List<string>>();
        if (pane == Pane.Network)
        {
            var existingRules = (Firewall.Read() ?? []).Select(r => r.Id).ToHashSet();
            foreach (var client in held)
            {
                var keys = facts.TryGetValue(client, out var f) ? BlockKeys(client, f) : [client.Key];
                keysByClient[client] = keys;
                foreach (var key in keys) ops.Add(new ElevatedOp.RemoveBlocks(key));
                var disabledIds = keys.SelectMany(key => Settings.DisabledRules.GetValueOrDefault(key) ?? [])
                    .Distinct(StringComparer.OrdinalIgnoreCase);
                ops.AddRange(disabledIds.Where(existingRules.Contains).Select(id => new ElevatedOp.SetRuleEnabled(id, true)));
            }
        }
        else
        {
            foreach (var client in held)
            {
                var keys = facts.TryGetValue(client, out var f) ? InternetBlockKeys(client, f) : [client.Key];
                keysByClient[client] = keys;
                foreach (var key in keys) ops.Add(new ElevatedOp.RemoveInternetBlocks(key));
            }
        }

        if (ops.Count > 0 && Elevated.Run(ops) is { } error)
        {
            var what = pane == Pane.Network ? "local network" : "internet";
            return LastActivity = Activity.Now($"Couldn't allow {what} for {displayName}: {error}", isError: true);
        }

        var canReblock = Helper.IsRunning;
        var timedMinutes = duration is NetworkDuration.Timed t ? Math.Clamp(t.Minutes, 1, AccessRequest.MaxMinutes) : (int?)null;
        var deadline = timedMinutes is { } mins ? DateTimeOffset.Now.AddMinutes(mins) : (DateTimeOffset?)null;
        var allowances = AllowancesFor(pane);
        foreach (var client in held)
        {
            if (pane == Pane.Network)
            {
                foreach (var key in keysByClient[client]) Settings.DisabledRules.Remove(key);
            }
            if (deadline is { } end && canReblock) allowances[client.Key] = end;
            else allowances.Remove(client.Key);
            allowanceRetry.Remove((client, pane));
        }
        try { Settings.Save(); } catch (IOException) { }
        Refresh(force: true);

        var label = pane == Pane.Network ? "local network" : "internet";
        return LastActivity = Activity.Now(timedMinutes is { } m && canReblock
            ? $"Allowed {label} for {displayName} for {Settings.Describe(m)}"
            : duration is NetworkDuration.Ongoing
                ? $"Allowed {label} for {displayName} without a timer"
                : $"Allowed {label} for {displayName}");
    }

    /// <summary>
    /// Lifts Revoke's local network block for <paramref name="clients"/> for
    /// <paramref name="minutes"/> minutes, then blocks them again automatically when the helper is running.
    /// </summary>
    public Activity AllowLocalNetworkTemporarily(IReadOnlyList<Client> clients, int minutes, string displayName) =>
        AllowNetwork(clients, Pane.Network, new NetworkDuration.Timed(minutes), displayName);

    /// <summary>
    /// Lifts Revoke's internet limit for <paramref name="clients"/> for
    /// <paramref name="minutes"/> minutes, then limits them again automatically when the helper is running.
    /// </summary>
    public Activity AllowInternetTemporarily(IReadOnlyList<Client> clients, int minutes, string displayName) =>
        AllowNetwork(clients, Pane.Internet, new NetworkDuration.Timed(minutes), displayName);

    /// <summary>Opens Windows Settings to let the person grant a privacy permission.</summary>
    public Activity OpenPrivacySettings(Pane pane, string displayName)
    {
        if (CapabilityOf(pane) is not { } capability)
            return LastActivity ?? Activity.Now("");
        Open(Consent.SettingsUri(capability));
        return LastActivity = Activity.Now($"Opened Settings for you to allow {Title(pane).ToLowerInvariant()} for {displayName}");
    }

    /// <summary>
    /// Revokes <paramref name="panes"/> for every client. Parts that need admin rights are
    /// gathered into one prompt, or skipped when <paramref name="allowAdmin"/> is false, as
    /// for the automatic revocations, which shouldn't raise a prompt out of nowhere.
    /// <paramref name="reason"/> finishes "… when …"; null means the person asked.
    /// </summary>
    public Activity Revoke(IReadOnlyList<Client> clients, IReadOnlyList<Pane> panes, string? reason, bool allowAdmin)
    {
        Refresh(force: true);
        var before = clients.Select(RowFor).OfType<Row>().ToDictionary(r => r.Client);
        var errors = new List<string>();
        var ops = new List<ElevatedOp>();
        var disabled = new List<(Client, List<string>)>();
        var serviceStarts = new List<(string, int)>();
        var keepStopped = new List<string>();
        var blockLinks = new List<string>();
        var keepTasksOff = new List<string>();
        var killed = 0;
        var killedFor = new HashSet<Client>();
        var taken = panes.ToList();

        foreach (var client in clients)
        {
            var name = DisplayName(client);
            if (!facts.TryGetValue(client, out var f)) continue;
            // An automatic revocation of an app's access, rather than one switch or a deadline.
            List<Pane> also = allowAdmin || panes.Count < 2 ? [] : AlsoRevoked(
                AllowancesFor(Pane.Network).ContainsKey(client.Key), AllowancesFor(Pane.Internet).ContainsKey(client.Key),
                Settings.LimitsInternetOnRevoke(client.Key) && ProgramsOf(client, f).Count > 0, IsInternetLimited(client));
            taken = taken.Union(also).ToList();
            // Startup goes first: a scheduled task that tries again every minute, like
            // T3 Code's service, mustn't start the app between stopping it and switching
            // the task off.
            foreach (var pane in panes.Union(also).OrderBy(p => p == Pane.Startup ? 0 : 1))
            {
                switch (pane)
                {
                    case Pane.Running:
                        var (n, errs) = Processes.KillTree(OwnProcs(f), self);
                        killed += n;
                        if (n > 0) killedFor.Add(client);
                        errors.AddRange(errs.Select(e => $"{name}: {e}"));
                        // Packaged services, and many others, let any user stop them.
                        foreach (var service in f.Services.Where(s => s.Running))
                        {
                            if (!Services.TrySet(service.Name, running: false)) ops.Add(new ElevatedOp.StopService(service.Name));
                        }
                        break;

                    case Pane.Startup:
                        // An app can register its task again, switched on, as an update of
                        // T3 Code's service does; Revoke then switches it off again.
                        if (f.Startup.Any(e => e.Item is StartupItem.Scheduled)) keepTasksOff.Add(client.Key);
                        foreach (var entry in f.Startup.Where(e => e.Enabled))
                        {
                            if (MachineStartupOp(entry.Item, false) is { } op)
                            {
                                ops.Add(op);
                                continue;
                            }
                            try { Startup.Set(entry.Item, false); }
                            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { errors.Add($"{name}: {e.Message}"); }
                        }
                        break;

                    case Pane.Service:
                        foreach (var service in f.Services)
                        {
                            keepStopped.Add(service.Name);
                            // Many services, and every packaged one, let any user stop them.
                            if (service.Running && !Services.TrySet(service.Name, running: false))
                                ops.Add(new ElevatedOp.StopService(service.Name));
                            // Only Windows' package installer can change how a packaged service
                            // starts, so Revoke keeps those stopped instead.
                            if (service.StartsWithWindows && !service.Packaged)
                            {
                                ops.Add(new ElevatedOp.SetServiceStart(service.Name, 3));
                                serviceStarts.Add((service.Name, service.Start));
                            }
                        }
                        break;

                    case Pane.Links:
                        if (f.Links.Count == 0) break;
                        blockLinks.Add(client.Key);
                        foreach (var handler in f.Links.Where(h => !h.Blocked || h.Moved))
                        {
                            try { Links.Block(handler); }
                            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { errors.Add($"{name}: {e.Message}"); }
                        }
                        break;

                    case Pane.Network:
                        var active = f.Inbound.Where(r => r.Active).Select(r => r.Id).ToList();
                        ops.AddRange(active.Select(id => new ElevatedOp.SetRuleEnabled(id, false)));
                        // Rebuilt whole, so an update's new programs and any legacy keys are covered.
                        foreach (var key in BlockKeys(client, f)) ops.Add(new ElevatedOp.RemoveBlocks(key));
                        ops.AddRange(ProgramsOf(client, f).Select(p => new ElevatedOp.BlockLocalNetwork(client.Key, name, p)));
                        if (active.Count > 0) disabled.Add((client, active));
                        break;

                    case Pane.Internet:
                        string[] allowedHosts = [.. InternetHosts.ForClient(client, f.Publisher ?? "", Settings.ExtraInternetHosts)];
                        foreach (var key in InternetBlockKeys(client, f)) ops.Add(new ElevatedOp.RemoveInternetBlocks(key));
                        ops.AddRange(ProgramsOf(client, f).Select(p => new ElevatedOp.BlockInternet(client.Key, name, p, allowedHosts)));
                        break;

                    default:
                        if (client.Family is not { } family) break;
                        var capability = CapabilityOf(pane)!.Value;
                        // Nothing to take away from an app that never asked.
                        if (!f.Consent.TryGetValue(capability, out var consent) || consent.Access is Access.Denied or Access.Unset) break;
                        try { Consent.Deny(family, capability); }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { errors.Add($"{name}: {e.Message}"); }
                        break;
                }
            }
        }

        if (keepStopped.Count > 0 || blockLinks.Count > 0 || keepTasksOff.Count > 0)
        {
            Settings.KeepStopped.UnionWith(keepStopped);
            Settings.BlockLinks.UnionWith(blockLinks);
            Settings.KeepTasksOff.UnionWith(keepTasksOff);
            try { Settings.Save(); }
            catch (IOException e) { errors.Add(e.Message); }
        }

        var skippedAdmin = false;
        if (ops.Count > 0)
        {
            if (!allowAdmin)
            {
                // Automatic revocations may use the installed helper, but must never raise UAC.
                if (Helper.IsRunning && Helper.Send(ops) is { } reply)
                {
                    if (reply.Error is { } error) errors.Add(error);
                    skippedAdmin = reply.Rejected.Count > 0;
                    var rejectedSet = reply.Rejected.ToHashSet();
                    var acceptedRuleIds = ops
                        .Select((op, i) => (op, i))
                        .Where(x => !rejectedSet.Contains(x.i) && x.op is ElevatedOp.SetRuleEnabled { Enabled: false })
                        .Select(x => ((ElevatedOp.SetRuleEnabled)x.op).Id)
                        .ToHashSet();
                    if (acceptedRuleIds.Count > 0)
                    {
                        foreach (var (client, ids) in disabled)
                        {
                            var saved = ids.Where(acceptedRuleIds.Contains).ToList();
                            if (saved.Count == 0) continue;
                            var list = Settings.DisabledRules.TryGetValue(client.Key, out var l) ? l : Settings.DisabledRules[client.Key] = [];
                            list.AddRange(saved.Except(list).ToList());
                        }
                        try { Settings.Save(); }
                        catch (IOException e) { errors.Add(e.Message); }
                    }
                }
                else
                {
                    skippedAdmin = true;
                }
            }
            else if (Elevated.Run(ops) is { } error)
            {
                errors.Add(error);
            }
            else
            {
                foreach (var (client, ids) in disabled)
                {
                    var list = Settings.DisabledRules.TryGetValue(client.Key, out var l) ? l : Settings.DisabledRules[client.Key] = [];
                    list.AddRange(ids.Except(list).ToList());
                }
                foreach (var (service, start) in serviceStarts) Settings.ServiceStarts.TryAdd(service, start);
                try { Settings.Save(); }
                catch (IOException e) { errors.Add(e.Message); }
            }
        }

        Refresh(force: true);
        ForgetEndedAllowances(clients);
        // Say only what this changed: an app that quit by itself meanwhile wasn't stopped by
        // Revoke, and switches that were already off weren't revoked.
        var changed = clients
            .Where(before.ContainsKey)
            .Select(c =>
            {
                var old = before[c];
                var now = RowFor(c);
                var off = taken.Where(p => old.IsOn(p) && now?.IsOn(p) != true).ToHashSet();
                if (killedFor.Contains(c)) off.Add(Pane.Running);
                return (old.Name, Off: off);
            })
            .Where(c => c.Off.Count > 0)
            .ToList();
        var stopped = changed.Where(c => c.Off.Contains(Pane.Running)).Select(c => c.Name).ToList();
        var revokedFor = changed.Where(c => c.Off.Any(p => p != Pane.Running)).Select(c => c.Name).ToList();
        var revokedPanes = taken.Where(p => p != Pane.Running && changed.Any(c => c.Off.Contains(p)));
        var revokedWhat = List(revokedPanes.Select(p => Title(p).ToLowerInvariant()));
        string text;
        if (errors.Count > 0)
        {
            var what = panes.Count == 1 ? Title(panes[0]).ToLowerInvariant() : "access";
            text = $"Couldn't revoke {what}: {errors[0]}";
        }
        else if (changed.Count == 0)
        {
            // Automatic runs often find nothing to do; only answer a click (unless admin was needed).
            if (reason is not null && !skippedAdmin) return LastActivity ?? Activity.Now("");
            text = "Nothing to revoke";
        }
        else if (revokedFor.Count == 0)
        {
            text = $"Stopped {List(stopped)}{(panes is [Pane.Running] && killed > 0 ? $" ({killed} processes)" : "")}";
        }
        else if (stopped.Count == 0)
        {
            text = $"Revoked {revokedWhat} for {List(revokedFor)}";
        }
        else if (stopped.SequenceEqual(revokedFor))
        {
            text = $"Stopped {List(stopped)} and revoked {(stopped.Count == 1 ? "its" : "their")} {revokedWhat}";
        }
        else
        {
            text = $"Stopped {List(stopped)}, and revoked {revokedWhat} for {List(revokedFor)}";
        }
        if (reason is not null) text += $" when {reason}";
        if (skippedAdmin) text += ". Services and firewall rules need you to click Revoke all watched";
        return LastActivity = Activity.Now(text, errors.Count > 0);
    }

    /// <summary>Stops and revokes everything for every watched app.</summary>
    public Activity RevokeAll() => Revoke(Snapshot.Watched.Select(r => r.Client).ToList(), AllAccessPanes, null, allowAdmin: true);

    /// <summary>Stops every watched app, everything they started, and their services, as
    /// switching Running off does, and leaves the other switches as they are.</summary>
    public Activity EndAll()
    {
        Refresh(force: true);
        var running = Snapshot.Watched.Where(r => r.IsOn(Pane.Running)).Select(r => r.Client).ToList();
        if (running.Count == 0) return LastActivity = Activity.Now("No watched apps are running");
        return Revoke(running, [Pane.Running], null, allowAdmin: true);
    }

    /// <summary>Gives every app back its own links and files, as before Revoke stood in, and
    /// stops asking about them: for before Revoke is removed.</summary>
    public Activity GiveAllLinksBack()
    {
        Settings.BlockLinks.Clear();
        Settings.Save();
        var count = Links.UnblockAll();
        Refresh(force: true);
        return LastActivity = Activity.Now(count == 0 ? "No app's links needed giving back" : "Gave every app its links back");
    }

    // Automatic revoking

    /// <summary>Runs every couple of seconds: refreshes, then revokes what the settings say
    /// should go. Returns what it did, if anything.</summary>
    public Activity? Tick()
    {
        Refresh();
        var due = new List<(Client, string)>();
        var orphans = new List<Proc>();
        var now = DateTimeOffset.Now;
        var alive = procs.Select(p => (p.Pid, p.Started)).ToHashSet();
        var quit = new List<Row>();
        var ended = new List<Client>();
        var seen = new HashSet<Client>();

        foreach (var row in Snapshot.Watched)
        {
            var rowFacts = facts.GetValueOrDefault(row.Client);
            var own = rowFacts is null ? [] : OwnProcs(rowFacts);
            var roots = own.Select(p => p.Pid).ToHashSet();
            var below = Processes.Descendants(procs, roots);
            var watch = watches.TryGetValue(row.Client, out var w) ? w : watches[row.Client] = new Watch();
            var tree = procs.Where(p => roots.Contains(p.Pid) || below.Contains(p.Pid)).ToList();
            var closes = Settings.ShouldRevoke(row.Client, row.Publisher, RevocationTrigger.CloseTrigger);
            watch.Publisher = row.Publisher;
            watch.Closes = closes;
            seen.Add(row.Client);

            if (closes && watch.Closed(own.Count > 0, row.HasWindow))
            {
                // It quit, if nothing of its own is left. Whatever it started that's still
                // running was left behind.
                if (own.Count == 0) orphans.AddRange(watch.Tree.Where(p => alive.Contains((p.Pid, p.Started))));
                due.Add((row.Client, "its last window closed"));
            }
            watch.Tree = tree;

            // An app that had a window open and isn't running any more quit, or was stopped.
            var running = own.Count > 0;
            if (running && row.HasWindow) watch.Opened = true;
            if (watch.WasRunning && !running && watch.Opened) quit.Add(row);
            // A CLI has no window to close. Once it stops running, that was its close.
            if (watch.WasRunning && !running && !watch.Opened && row.Client.IsCli && closes) ended.Add(row.Client);
            if (!running)
            {
                watch.Opened = false;
                limitRetry.Remove(row.Client);
            }
            watch.WasRunning = running;

            if (row.Deadline is { } deadline && deadline <= now)
            {
                if (!limitRetry.TryGetValue(row.Client, out var retryAt) || retryAt <= now)
                    due.Add((row.Client, "its time limit ran out"));
            }
        }

        // An app with nothing to show but its processes (no links, no startup entry) has
        // no row once it quits. What it left running is still there to stop.
        foreach (var (client, watch) in watches.Where(pair => !seen.Contains(pair.Key)).ToList())
        {
            // Not one that's still running without a row of its own: no longer watched,
            // or another app's helper now.
            if (facts.GetValueOrDefault(client) is { Procs.Count: > 0 } || !Settings.IsWatched(client, watch.Publisher))
            {
                watches.Remove(client);
                continue;
            }
            if (watch.Closes && watch.Closed(running: false, hasWindow: false))
                orphans.AddRange(watch.Tree.Where(p => alive.Contains((p.Pid, p.Started))));
            watches.Remove(client);
        }

        Activity? activity = KeepServicesStopped() ?? KeepServicesOnDemand();
        activity = StopServicesWithoutApp() ?? activity;
        activity = KeepLinksBlocked() ?? activity;
        activity = KeepTasksOff(now) ?? activity;
        activity = KeepFirewallBlocks() ?? activity;
        if (orphans.Count > 0)
        {
            var (n, _) = Processes.KillTree(orphans, self);
            if (n > 0) activity = LastActivity = Activity.Now($"Stopped {n} process{(n == 1 ? "" : "es")} a watched app left running when it quit");
        }

        activity = EndExpired(Pane.Network, now) ?? activity;
        activity = EndExpired(Pane.Internet, now) ?? activity;

        foreach (var (client, reason) in due)
        {
            activity = Revoke([client], Automatic, reason, allowAdmin: false);
            if (reason == "its time limit ran out" && RowFor(client)?.Deadline is { } d && d <= now)
                limitRetry[client] = now.AddMinutes(5);
        }
        foreach (var row in quit) activity = AppQuit(row) ?? activity;
        // Links only: nothing should open a CLI nobody's using, but its scheduled task may
        // be the person's own, run on a timer, and each run ends by itself.
        foreach (var client in ended) activity = Revoke([client], [Pane.Links], "it stopped running", allowAdmin: false);
        return activity;
    }

    /// <summary>The change that switches a startup entry for every user, which needs admin
    /// rights. Null for an entry this user can switch.</summary>
    static ElevatedOp? MachineStartupOp(StartupItem item, bool enabled) => item switch
    {
        StartupItem.Run { Machine: true } run => new ElevatedOp.SetMachineStartup(run.Wow64, run.Name, enabled),
        StartupItem.Shortcut { Machine: true } shortcut => new ElevatedOp.SetMachineStartup(false, shortcut.Name, enabled, Folder: true),
        _ => null,
    };

    /// <summary>
    /// Switches off again the scheduled tasks of apps whose Startup is off in Revoke, when
    /// a task is registered again: registering replaces the task, switched on. Tasks are
    /// read once a minute, so this follows within a minute. Needs no admin rights.
    /// </summary>
    Activity? KeepTasksOff(DateTimeOffset now)
    {
        if (Settings.KeepTasksOff.Count == 0 || tasksRetry > now) return null;
        var retaken = new List<string>();
        var failed = false;
        foreach (var (client, f) in facts)
        {
            if (!Settings.KeepTasksOff.Contains(client.Key)) continue;
            foreach (var entry in f.Startup.Where(e => e.Enabled && e.Item is StartupItem.Scheduled))
            {
                try
                {
                    Startup.Set(entry.Item, false);
                    retaken.Add(f.Name ?? FallbackName(client));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { failed = true; }
            }
        }
        // Not on every tick, while Task Scheduler refuses.
        if (failed) tasksRetry = now.AddMinutes(1);
        if (retaken.Count == 0) return null;
        Refresh(force: true);
        var names = retaken.Distinct().ToList();
        return LastActivity = Activity.Now(
            $"{List(names)} registered {(names.Count == 1 ? "its" : "their")} scheduled task again, so Revoke switched it off. Switch Startup on to allow it");
    }

    /// <summary>
    /// Quitting a watched app revokes opted-in watched apps from its developer once none of
    /// them has a window open, as Revoke for macOS does. Quitting ChatGPT also covers Codex
    /// Computer Use, which runs without a window.
    /// </summary>
    Activity? AppQuit(Row row)
    {
        var vendor = Settings.VendorOf(row.Client, row.Publisher);
        List<Row> team = vendor.Length == 0 ? [row]
            : Snapshot.Watched.Where(r => Settings.VendorOf(r.Client, r.Publisher) == vendor).ToList();
        if (team.Any(r => r.HasWindow)) return null;
        var trigger = new RevocationTrigger.Quit(vendor, row.Client);
        var targets = team.Where(r => Settings.ShouldRevoke(r.Client, r.Publisher, trigger))
            .Select(r => r.Client).ToList();
        return targets.Count == 0 ? null : Revoke(targets, OnQuit, $"{row.Name} quit", allowAdmin: false);
    }

    /// <summary>
    /// Stops services switched off in Revoke that started again: at boot, or because their
    /// app started them. As the user where Windows allows it, through the helper otherwise,
    /// and never with a UAC prompt, which mustn't appear out of nowhere.
    /// </summary>
    Activity? KeepServicesStopped()
    {
        var started = services.Where(s => s.Running && Settings.KeepStopped.Contains(s.Name)).ToList();
        if (started.Count == 0) return null;
        var stopped = started.Where(s => Services.TrySet(s.Name, running: false)).Select(s => s.Name).ToList();
        var rest = started.Where(s => !stopped.Contains(s.Name)).Select(s => (ElevatedOp)new ElevatedOp.StopService(s.Name)).ToList();
        if (rest.Count > 0 && Helper.Send(rest) is { Error: null } reply)
        {
            stopped.AddRange(rest.Where((_, i) => !reply.Rejected.Contains(i)).Select(op => ((ElevatedOp.StopService)op).Name));
        }
        if (stopped.Count == 0) return null;
        return LastActivity = Activity.Now($"Stopped {List(stopped)}, which Revoke keeps stopped");
    }

    /// <summary>
    /// Takes links and files back from apps Revoke asks about, when the app registers
    /// itself for them again (an update re-registers a packaged app's), or when Revoke has
    /// moved. Needs no admin rights, so it's done
    /// without asking.
    /// </summary>
    Activity? KeepLinksBlocked()
    {
        if (Settings.BlockLinks.Count == 0) return null;
        var retaken = new List<string>();
        var changed = false;
        foreach (var (client, f) in facts)
        {
            if (!Settings.BlockLinks.Contains(client.Key)) continue;
            foreach (var handler in f.Links.Where(h => !h.Blocked || h.Moved))
            {
                try
                {
                    Links.Block(handler);
                    changed = true;
                    if (!handler.Blocked) retaken.Add(f.Name ?? FallbackName(client));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { }
            }
        }
        if (!changed) return null;
        linksWritten = true;
        Refresh();
        if (retaken.Count == 0) return null;
        var names = retaken.Distinct().ToList();
        return LastActivity = Activity.Now($"{List(names)} registered {(names.Count == 1 ? "its" : "their")} links again, so Revoke took them back");
    }

    /// <summary>Extends existing firewall blocks to new app versions and helpers without
    /// removing the old rules first. Only the installed helper may do this in the background;
    /// a missing helper must never cause an unexpected UAC prompt.</summary>
    Activity? KeepFirewallBlocks()
    {
        if (!Helper.IsRunning || !Helper.IsCurrent) return null;
        var now = DateTimeOffset.UtcNow;
        var ops = new List<ElevatedOp>();
        var repairing = new List<(Client Client, Pane Pane, string Name)>();
        var disabling = new List<(Client Client, string Id, int Index)>();
        foreach (var (client, f) in facts)
        {
            if (f.Blocks.Count == 0 && f.InternetBlocks.Count == 0) continue;
            var programs = ProgramsOf(client, f);
            if (programs.Count == 0) continue;
            var name = f.Name ?? FallbackName(client);

            if (f.Blocks.Count > 0)
            {
                var key = (client, Pane.Network);
                var planned = PlanFirewallRepair(client, name, Pane.Network, programs, f.Blocks, f.Inbound, []);
                if (planned.Count == 0) firewallRepairRetry.Remove(key);
                else if (!firewallRepairRetry.TryGetValue(key, out var retry) || retry <= now)
                {
                    var start = ops.Count;
                    ops.AddRange(planned);
                    disabling.AddRange(planned.Select((op, index) => (op, index))
                        .Where(item => item.op is ElevatedOp.SetRuleEnabled { Enabled: false })
                        .Select(item => (client, ((ElevatedOp.SetRuleEnabled)item.op).Id, start + item.index)));
                    repairing.Add((client, Pane.Network, name));
                    firewallRepairRetry[key] = now.AddMinutes(1);
                }
            }

            if (f.InternetBlocks.Count > 0)
            {
                var key = (client, Pane.Internet);
                string[] hosts = [.. InternetHosts.ForClient(client, f.Publisher ?? "", Settings.ExtraInternetHosts)];
                var planned = PlanFirewallRepair(client, name, Pane.Internet, programs, f.InternetBlocks, [], hosts);
                if (planned.Count == 0) firewallRepairRetry.Remove(key);
                else if (!firewallRepairRetry.TryGetValue(key, out var retry) || retry <= now)
                {
                    ops.AddRange(planned);
                    repairing.Add((client, Pane.Internet, name));
                    firewallRepairRetry[key] = now.AddMinutes(1);
                }
            }
        }
        if (ops.Count == 0) return null;

        var reply = Helper.Send(ops);
        string? saveError = null;
        if (reply is not null && disabling.Count > 0)
        {
            var after = Firewall.Read()?.ToDictionary(rule => rule.Id);
            if (after is null) saveError = "couldn't read the changed firewall rules";
            else
            {
                var rejected = reply.Rejected.ToHashSet();
                var changed = false;
                foreach (var (client, id, index) in disabling)
                {
                    if (rejected.Contains(index) || !after.TryGetValue(id, out var rule) || rule.Active) continue;
                    var saved = Settings.DisabledRules.TryGetValue(client.Key, out var list)
                        ? list : Settings.DisabledRules[client.Key] = [];
                    if (saved.Contains(id)) continue;
                    saved.Add(id);
                    changed = true;
                }
                if (changed)
                {
                    try { Settings.Save(); }
                    catch (IOException e) { saveError = e.Message; }
                }
            }
        }
        Refresh(force: true);
        var failed = reply is null ? "the admin helper did not answer"
            : reply.Error ?? saveError ?? (reply.Rejected.Count > 0 ? "the admin helper declined a rule" : null);
        if (failed is not null)
            return LastActivity = Activity.Now($"Couldn't update firewall blocks: {failed}", isError: true);

        var stillStale = repairing.Where(r => RowFor(r.Client)?.Cells[r.Pane].Stale == true).ToList();
        if (stillStale.Count > 0)
            return LastActivity = Activity.Now($"Couldn't update firewall blocks for {List(stillStale.Select(r => r.Name).Distinct())}", isError: true);

        foreach (var (client, pane, _) in repairing)
        {
            if (RowFor(client)?.Cells[pane].Stale == false)
                firewallRepairRetry.Remove((client, pane));
        }
        var names = repairing.Select(r => r.Name).Distinct().ToList();
        return LastActivity = Activity.Now($"Repaired firewall blocks for {List(names)}");
    }

    /// <summary>
    /// Switches the option that watched apps' services start only when the apps start them,
    /// not with Windows. On, they're set to Manual (from the next restart); off, they go back
    /// to how they started before.
    /// </summary>
    public Activity SetServicesStartOnDemand(bool on)
    {
        Settings.ServicesStartOnDemand = on;
        Settings.Save();
        Refresh(force: true);
        var watchedServices = WatchedServices();
        List<ElevatedOp> ops;
        if (on)
        {
            ops = watchedServices.Where(s => s.StartsWithWindows).Select(s => (ElevatedOp)new ElevatedOp.SetServiceStart(s.Name, 3)).ToList();
            foreach (var service in watchedServices.Where(s => s.StartsWithWindows)) Settings.ServiceStarts.TryAdd(service.Name, service.Start);
        }
        else
        {
            ops = watchedServices
                .Where(s => Settings.ServiceStarts.TryGetValue(s.Name, out var start) && start != s.Start && !Settings.KeepStopped.Contains(s.Name))
                .Select(s => (ElevatedOp)new ElevatedOp.SetServiceStart(s.Name, Settings.ServiceStarts[s.Name]))
                .ToList();
        }
        var error = Elevated.Run(ops);
        if (error is null && !on)
        {
            foreach (var op in ops.OfType<ElevatedOp.SetServiceStart>()) Settings.ServiceStarts.Remove(op.Name);
        }
        Settings.Save();
        Refresh(force: true);
        var names = List(ops.OfType<ElevatedOp.SetServiceStart>().Select(o => o.Name));
        return LastActivity = error is not null ? Activity.Now($"Couldn't change how services start: {error}", true)
            : ops.Count == 0 ? Activity.Now(on ? "Watched apps' services already start only when asked" : "Watched apps' services start as they did")
            : Activity.Now(on ? $"{names} will start only when an app starts it, from the next restart" : $"{names} starts with Windows again");
    }

    /// <summary>
    /// While services are meant to start on demand, this sets any that start with Windows to
    /// Manual: ones the option hasn't reached yet, like on a new install once the helper is
    /// there, and ones an app update set back. Through the helper only: never with a UAC
    /// prompt, which mustn't appear out of nowhere.
    /// </summary>
    Activity? KeepServicesOnDemand()
    {
        if (!Settings.ServicesStartOnDemand) return null;
        var reset = WatchedServices().Where(s => s.StartsWithWindows && !Settings.KeepStopped.Contains(s.Name)).ToList();
        // Asking a helper that isn't running would wait for its pipe on every tick.
        if (reset.Count == 0 || !Helper.IsRunning) return null;
        var ops = reset.Select(s => (ElevatedOp)new ElevatedOp.SetServiceStart(s.Name, 3)).ToList();
        if (Helper.Send(ops) is not { Error: null } reply) return null;
        var changed = reset.Where((_, i) => !reply.Rejected.Contains(i)).ToList();
        if (changed.Count == 0) return null;
        var again = changed.Where(s => Settings.ServiceStarts.ContainsKey(s.Name)).ToList();
        var first = changed.Except(again).ToList();
        foreach (var service in first) Settings.ServiceStarts[service.Name] = service.Start;
        if (first.Count > 0) Settings.Save();
        // Reread at the next minute's refresh; the registry already says Manual.
        packagesRead = DateTime.MinValue;
        return LastActivity = Activity.Now(first.Count > 0
            ? $"Set {List(first.Select(s => s.Name))} to start only when an app starts it, from the next restart"
            : $"Set {List(again.Select(s => s.Name))} to start only when an app starts it again, after an update changed it");
    }

    /// <summary>
    /// While services are meant to start on demand, stops a watched app's service that's
    /// running while the app itself isn't: one Windows started at boot or during an app
    /// update (which can set it back to Automatic before Revoke sets it to Manual again),
    /// or one the app left running when it quit. Opening the app starts it again. As the
    /// user where Windows allows it, through the helper otherwise, never with a UAC prompt.
    /// </summary>
    Activity? StopServicesWithoutApp()
    {
        if (!Settings.ServicesStartOnDemand) return null;
        var idle = new List<Service>();
        foreach (var row in Snapshot.Watched)
        {
            if (facts.GetValueOrDefault(row.Client) is not { } f) continue;
            var helpers = f.Helpers.Select(h => facts.GetValueOrDefault(h)).OfType<Facts>().ToList();
            var appServices = f.Services.Concat(helpers.SelectMany(h => h.Services))
                .Where(s => !Settings.KeepStopped.Contains(s.Name)).ToList();
            if (!appServices.Any(s => s.Running)) continue;
            if (AppRunning(procs, f.Procs.Concat(helpers.SelectMany(h => h.Procs)), appServices, row.Client.Family)) continue;
            idle.AddRange(appServices.Where(s => s.Running));
        }
        idle = idle.DistinctBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        // A service counts as running until it has stopped, which can take longer than a
        // tick: it's asked once, so the log says so once.
        stopping.IntersectWith(idle.Select(s => s.Name));
        idle.RemoveAll(s => stopping.Contains(s.Name));
        if (idle.Count == 0) return null;
        var stopped = idle.Where(s => Services.TrySet(s.Name, running: false)).Select(s => s.Name).ToList();
        var rest = idle.Where(s => !stopped.Contains(s.Name)).Select(s => (ElevatedOp)new ElevatedOp.StopService(s.Name)).ToList();
        if (rest.Count > 0 && Helper.IsRunning && Helper.Send(rest) is { Error: null } reply)
        {
            stopped.AddRange(rest.Where((_, i) => !reply.Rejected.Contains(i)).Select(op => ((ElevatedOp.StopService)op).Name));
        }
        stopping.UnionWith(stopped);
        if (stopped.Count == 0) return null;
        return LastActivity = Activity.Now($"Stopped {List(stopped)}, which was running without its app; it starts again when you open the app");
    }

    /// <summary>Services StopServicesWithoutApp asked to stop that hadn't stopped by the last tick.</summary>
    readonly HashSet<string> stopping = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether any of an app's processes is the app itself rather than one of its
    /// services or something a service started. A service's process can carry the app's
    /// package identity, so it lands among the app's processes. For ChatGPT, a Codex CLI
    /// started from a terminal counts too, since it uses ChatGPT's sandbox service.</summary>
    internal static bool AppRunning(IReadOnlyList<Proc> all, IEnumerable<Proc> own, IReadOnlyList<Service> appServices, string? family)
    {
        var programs = appServices.Select(s => s.Program).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var names = appServices.Select(s => Path.GetFileName(s.Program)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool IsService(Proc p) => p.Path is { } path ? programs.Contains(path) : names.Contains(p.Name);
        var serviceRoots = all.Where(IsService).Select(p => p.Pid).ToHashSet();
        var serviceTree = Processes.Descendants(all, serviceRoots);
        serviceTree.UnionWith(serviceRoots);
        if (own.Any(p => !serviceTree.Contains(p.Pid))) return true;
        return IsChatGpt(family) && CodexCliRunning(all.Where(p => !serviceTree.Contains(p.Pid)));
    }

    static bool IsChatGpt(string? family) => family?.StartsWith("OpenAI.Codex_", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>Whether a Codex CLI is running outside ChatGPT's package: one installed with
    /// npm, or ChatGPT's copy started from a terminal.</summary>
    internal static bool CodexCliRunning(IEnumerable<Proc> procs) =>
        procs.Any(p => p.Name.Equals("codex.exe", StringComparison.OrdinalIgnoreCase) && !IsChatGpt(p.Family));

    List<Service> WatchedServices() =>
        Snapshot.Watched.SelectMany(r => facts.GetValueOrDefault(r.Client)?.Services ?? [])
            .Concat(Snapshot.Watched.SelectMany(r => facts.GetValueOrDefault(r.Client)?.Helpers ?? [])
                .SelectMany(h => facts.GetValueOrDefault(h)?.Services ?? []))
            .DistinctBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    /// <summary>The session locked or the PC is going to sleep.</summary>
    public Activity? Locked(string reason)
    {
        var targets = Snapshot.Watched
            .Where(r => Settings.ShouldRevoke(r.Client, r.Publisher, RevocationTrigger.LockTrigger))
            .Select(r => r.Client).ToList();
        return targets.Count == 0 ? null : Revoke(targets, Automatic, reason, allowAdmin: false);
    }

    // Helpers

    public static Capability? CapabilityOf(Pane pane) => pane switch
    {
        Pane.Screen => Capability.ScreenCapture,
        Pane.Camera => Capability.Camera,
        Pane.Microphone => Capability.Microphone,
        Pane.Location => Capability.Location,
        _ => null,
    };

    public static string Title(Pane pane) => pane switch
    {
        Pane.Running => "Running",
        Pane.Startup => "Startup",
        Pane.Service => "Service",
        Pane.Links => "Links",
        Pane.Screen => "Screen capture",
        Pane.Camera => "Camera",
        Pane.Microphone => "Microphone",
        Pane.Location => "Location",
        Pane.Internet => "Internet",
        _ => "Local network",
    };

    static void Open(string target) => Process.Start(new ProcessStartInfo("explorer.exe", target) { UseShellExecute = false });

    static string FallbackName(Client client) => client.Kind switch
    {
        ClientKind.Package => client.Id.Split('_')[0],
        ClientKind.Cli => AgentCli.ById.TryGetValue(client.Key, out var cli) ? cli.Name : client.Id,
        _ => Path.GetFileNameWithoutExtension(client.Id.Split('\\')[^1]),
    };

    /// <summary>Clearer names for programs whose own names are confusing in a list.</summary>
    internal static string? KnownName(string path)
    {
        var pattern = Client.Pattern(path);
        if (pattern.EndsWith(@"\claude\claude-code\*\claude.exe") || pattern.EndsWith(@"\.local\bin\claude.exe")
            || (pattern.Contains(@"\winget\packages\anthropic.claudecode_") && pattern.EndsWith(@"\claude.exe"))
            || (pattern.Contains(@"\claude-data\claude_") && pattern.Contains(@"\claude-code\") && pattern.EndsWith(@"\claude.exe"))) return "Claude Code";
        if (pattern.EndsWith(@"\openai\codex\bin\*\codex.exe") || pattern.EndsWith(@"\openai\codex\bin\codex.exe")) return "Codex CLI";
        if (pattern.EndsWith(@"\codex-computer-use-swift.exe")) return "Codex Computer Use";
        if (pattern.EndsWith(@"\t3 code (dev).exe")) return "T3 Code (Dev)";
        if (pattern.EndsWith(@"\t3 code (beta).exe") || pattern.EndsWith(@"\t3 code.exe")) return "T3 Code";
        return null;
    }

    /// <summary>A line under the name for apps whose name alone doesn't say what they are,
    /// as Revoke for macOS shows.</summary>
    internal static string? RoleOf(Client client)
    {
        if (client.IsCli) return AgentCli.ById.TryGetValue(client.Key, out var cli) ? cli.Role : null;
        // OpenAI renamed the Codex app ChatGPT, keeping Codex's package name.
        if (client.Family?.StartsWith("OpenAI.Codex_", StringComparison.OrdinalIgnoreCase) == true) return "Includes Codex";
        if (client.Kind != ClientKind.Exe) return null;
        // The Claude Code that Claude's Code tab runs, which Claude keeps in its own folder.
        if (client.Id.EndsWith(@"\claude\claude-code\*\claude.exe")) return "Runs Claude's Code tab";
        if (client.Id.Contains(@"\claude-data\claude_") && client.Id.Contains(@"\claude-code\") && client.Id.EndsWith(@"\claude.exe")) return "Runs Claude's Code tab";
        if (client.Id.EndsWith(@"\codex-computer-use-swift.exe")) return "ChatGPT's computer use agent";
        if (client.Id.Contains(@"\t3code-dev\") || client.Id.EndsWith(@"\t3 code (dev).exe")) return "Runs coding agents";
        if (client.Id.Contains(@"\cursor\") && client.Id.EndsWith(@"\cursor.exe")) return "Includes Cursor's agent";
        if ((client.Id.Contains(@"\opencode\") || client.Id.Contains(@"\opencode desktop\")) && client.Id.EndsWith(@"\opencode.exe")) return "OpenCode's coding agent";
        return null;
    }

    /// <summary>The program's description, as Task Manager shows it.</summary>
    string? Description(string path)
    {
        if (descriptions.TryGetValue(path, out var cached)) return cached;
        string? description = null;
        try { description = FileVersionInfo.GetVersionInfo(path).FileDescription?.Trim(); }
        catch (FileNotFoundException) { }
        return descriptions[path] = string.IsNullOrEmpty(description) ? null : description;
    }

    /// <summary>A sentence for services Windows starts on demand (a start trigger, like
    /// Claude's CoworkVMService starting when something connects to its pipe), or "".</summary>
    static string StartsOnDemand(IEnumerable<Service> services) =>
        services.Any(s => s.HasStartTrigger) ? " Windows also starts it whenever an app asks for it." : "";

    /// <summary>"A", "A and B", "A, B, and C".</summary>
    public static string List(IEnumerable<string> items)
    {
        var list = items.ToList();
        return list.Count switch
        {
            0 => "",
            1 => list[0],
            2 => $"{list[0]} and {list[1]}",
            _ => $"{string.Join(", ", list[..^1])}, and {list[^1]}",
        };
    }
}
