namespace Revoke.Core;

public sealed record CliInstall(string? PrimaryPath, IReadOnlyList<string> Executables);

/// <summary>
/// Known coding-agent CLIs that can run standalone outside a desktop or packaged app.
/// Each uses a stable <c>cli:&lt;slug&gt;</c> key so versioned binary paths stay one row.
/// </summary>
public sealed record AgentCli(
    string Id,
    string Slug,
    string Name,
    string Role,
    string? InternetVendor,
    bool HasDesktopApp,
    string? VendorOverride,
    IReadOnlyList<string> Aliases,
    IReadOnlyList<string> PathMarkers,
    IReadOnlyList<string> ExcludedPathMarkers,
    IReadOnlyList<string> CommandNames,
    IReadOnlyList<string> LocalBinOnlyNames,
    IReadOnlyList<string> ScriptMarkers,
    IReadOnlyList<string> ScriptCommandNames,
    IReadOnlyList<string> PublisherPrefixes)
{
    public const string Prefix = "cli:";

    static readonly string[] ExecutableExtensions = [".exe", ".cmd", ".bat", ".ps1"];
    static readonly string[] ScriptExtensions = [".mjs", ".cjs", ".js", ".cmd", ".bat", ".ps1", ".exe"];

    static readonly HashSet<string> InterpreterNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "node", "bun", "deno", "sh", "bash", "zsh", "env", "cmd", "powershell", "pwsh", "py", "pyw",
    };

    static readonly HashSet<string> PreloadFlags = new(StringComparer.Ordinal)
    {
        "-r", "--require", "--import", "--loader",
    };

    static readonly HashSet<string> CmdFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "/c", "/k", "/d", "/s",
    };

    static readonly string[] StandardBinDirMarkers =
    [
        "/.local/bin/",
        "/appdata/roaming/npm/",
        "/.bun/bin/",
        "/.npm-global/bin/",
        "/.volta/bin/",
        "/.cargo/bin/",
        "/node_modules/.bin/",
        "/.nvm/",
        "/.fnm/",
        "/.asdf/",
        "/.mise/",
        "/.pnpm/",
        "/microsoft/winget/links/",
        "/scoop/shims/",
        "/chocolatey/bin/",
        "/opt/homebrew/bin/",
        "/opt/homebrew/cellar/",
        "/opt/homebrew/caskroom/",
        "/usr/local/bin/",
        "/usr/local/cellar/",
        "/usr/local/caskroom/",
    ];

    /// <summary>
    /// Folders under T3 Code's tools folder (%USERPROFILE%\.t3\tools\&lt;name&gt;) that hold
    /// another agent's CLI rather than a tool of T3 Code's own: the Codex and Antigravity
    /// copies T3 Code manages itself, and agents it installs from the ACP registry, under
    /// their registry IDs. Each belongs to its own CLI's row, so it gets that CLI's name
    /// and hosts. Registry agents Revoke doesn't know stay in T3 Code's row.
    /// </summary>
    static readonly string[] T3ManagedAgents =
    [
        "antigravity-acp", "claude-acp", "codex", "codex-acp", "cursor", "devin", "factory-droid",
        "gemini", "github-copilot-cli", "grok-build", "kiro", "muse-code", "opencode", "opencode-v2", "pi-acp",
    ];

    static string[] T3Tools(params string[] names) => [.. names.Select(name => $"/.t3/tools/{name}/")];

    public static readonly IReadOnlyList<AgentCli> All =
    [
        new(
            Id: "cli:t3",
            Slug: "t3",
            Name: "T3 Code",
            Role: "Runs coding agents",
            InternetVendor: null,
            HasDesktopApp: true,
            VendorOverride: null,
            Aliases: ["com.t3tools.t3code"],
            PathMarkers: ["/.t3/runtime/", "/.t3/bin/t3", "/.t3/tools/", "/programs/t3code/", "/t3code/t3 code", "/t3code/resources/"],
            ExcludedPathMarkers: [.. T3Tools(T3ManagedAgents), "/t3code-dev/", "t3 code (dev)", "uninstall"],
            CommandNames: ["t3"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.t3/runtime/", "/.t3/bin/t3", "/.t3/tools/", "apps/server/dist/bin.mjs", "/node_modules/t3/"],
            ScriptCommandNames: ["t3"],
            PublisherPrefixes: ["T3 Tools"]),
        new(
            Id: "cli:claude",
            Slug: "claude",
            Name: "Claude Code",
            Role: "Anthropic's coding agent CLI",
            InternetVendor: "anthropic",
            HasDesktopApp: false,
            VendorOverride: "anthropic",
            Aliases: ["com.anthropic.claude-code"],
            PathMarkers: ["/.local/share/claude/versions/", "/@anthropic-ai/claude-code/", "/claude-agent-acp/", "/winget/packages/anthropic.claudecode_", .. T3Tools("claude-acp")],
            ExcludedPathMarkers: ["/claude/claude-code/", "/claude-data/claude_"],
            CommandNames: ["claude", "claude-agent-acp"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/@anthropic-ai/claude-code/", "/.local/share/claude/versions/", "/claude-agent-acp/", .. T3Tools("claude-acp")],
            ScriptCommandNames: ["claude", "claude-agent-acp"],
            PublisherPrefixes: []),
        new(
            Id: "cli:codex",
            Slug: "codex",
            Name: "Codex CLI",
            Role: "OpenAI's coding agent CLI",
            InternetVendor: "openai",
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.codex/", "/@openai/codex/", "/@agentclientprotocol/codex-acp/", "/programs/openai/codex/", "/openai/codex/bin/", .. T3Tools("codex", "codex-acp")],
            ExcludedPathMarkers: [],
            CommandNames: ["codex", "codex-code-mode-host", "codex-exec-server", "codex-acp", "codex-command-runner"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/@openai/codex/", "/.codex/", "/@agentclientprotocol/codex-acp/", .. T3Tools("codex", "codex-acp")],
            ScriptCommandNames: ["codex", "codex-acp"],
            PublisherPrefixes: []),
        new(
            Id: "cli:agy",
            Slug: "agy",
            Name: "Antigravity CLI",
            Role: "Google's coding agent CLI",
            InternetVendor: "antigravity",
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.t3/tools/antigravity-acp/", "/appdata/local/agy/bin/"],
            ExcludedPathMarkers: ["/programs/antigravity/", "/programs/antigravity ide/", "/antigravity.app/"],
            CommandNames: ["agy", "antigravity"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.t3/tools/antigravity-acp/"],
            ScriptCommandNames: ["agy", "antigravity"],
            PublisherPrefixes: []),
        new(
            Id: "cli:cursor-agent",
            Slug: "cursor-agent",
            Name: "Cursor CLI",
            Role: "Cursor's coding agent CLI",
            InternetVendor: "anysphere",
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.local/share/cursor-agent/", "/.cursor-agents/", "/dist-package/cursor-agent", "/appdata/local/cursor-agent/", .. T3Tools("cursor")],
            ExcludedPathMarkers: [],
            CommandNames: ["cursor-agent"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.local/share/cursor-agent/", "/.cursor-agents/", "/dist-package/cursor-agent", "/appdata/local/cursor-agent/", .. T3Tools("cursor")],
            ScriptCommandNames: ["cursor-agent"],
            PublisherPrefixes: []),
        new(
            Id: "cli:grok",
            Slug: "grok",
            Name: "Grok CLI",
            Role: "Grok's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.grok/agent-host-daemon", "/.grok/build-desktop", "/@xai-official/grok/", .. T3Tools("grok-build")],
            ExcludedPathMarkers: ["/programs/cursor/", "/cursor/resources/"],
            CommandNames: ["grok", "grok-cli", "grok-build"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.grok/agent-host-daemon", "/.grok/build-desktop", "/@xai-official/grok/", .. T3Tools("grok-build")],
            ScriptCommandNames: ["grok", "grok-cli", "grok-build"],
            PublisherPrefixes: []),
        new(
            Id: "cli:copilot",
            Slug: "copilot",
            Name: "GitHub Copilot CLI",
            Role: "GitHub's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.copilot/", "/copilot-cli/", "/@github/copilot/", "/@github/copilot-win32-", .. T3Tools("github-copilot-cli")],
            ExcludedPathMarkers: [],
            CommandNames: ["copilot"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.copilot/", "/copilot-cli/", "/@github/copilot/", "/@github/copilot-win32-", .. T3Tools("github-copilot-cli")],
            ScriptCommandNames: ["copilot"],
            PublisherPrefixes: []),
        new(
            Id: "cli:kiro",
            Slug: "kiro",
            Name: "Kiro CLI",
            Role: "Kiro's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.kiro/", "/kirocli/", .. T3Tools("kiro")],
            ExcludedPathMarkers: [],
            CommandNames: ["kiro-cli"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.kiro/", "/kirocli/", .. T3Tools("kiro")],
            ScriptCommandNames: ["kiro-cli"],
            PublisherPrefixes: []),
        new(
            Id: "cli:opencode",
            Slug: "opencode",
            Name: "OpenCode CLI",
            Role: "OpenCode's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.opencode/", "/opencode-ai/", .. T3Tools("opencode", "opencode-v2")],
            ExcludedPathMarkers: ["/programs/opencode/", "/programs/opencode desktop/", "/opencode desktop/"],
            CommandNames: ["opencode"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.opencode/", "/opencode-ai/", .. T3Tools("opencode", "opencode-v2")],
            ScriptCommandNames: ["opencode"],
            PublisherPrefixes: []),
        new(
            Id: "cli:pi",
            Slug: "pi",
            Name: "Pi CLI",
            Role: "Pi's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/pi-coding-agent/", "/.pi/", "/pi-acp/", .. T3Tools("pi-acp")],
            ExcludedPathMarkers: [],
            CommandNames: ["pi-acp"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/pi-coding-agent/", "/.pi/", "/pi-acp/"],
            ScriptCommandNames: ["pi", "pi-acp"],
            PublisherPrefixes: []),
        new(
            Id: "cli:muse",
            Slug: "muse",
            Name: "Muse Code",
            Role: "Meta's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.muse/", .. T3Tools("muse-code")],
            ExcludedPathMarkers: [],
            CommandNames: ["muse"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.muse/", .. T3Tools("muse-code")],
            ScriptCommandNames: ["muse"],
            PublisherPrefixes: []),
        new(
            Id: "cli:fx",
            Slug: "fx",
            Name: "fx CLI",
            Role: "Vercel's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.fx/"],
            ExcludedPathMarkers: [],
            CommandNames: [],
            LocalBinOnlyNames: ["fx"],
            ScriptMarkers: ["/.fx/"],
            ScriptCommandNames: [],
            PublisherPrefixes: []),
        new(
            Id: "cli:devin",
            Slug: "devin",
            Name: "Devin CLI",
            Role: "Devin's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.devin/", "/devin-cli/", .. T3Tools("devin")],
            ExcludedPathMarkers: [],
            CommandNames: ["devin"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/.devin/", "/devin-cli/", .. T3Tools("devin")],
            ScriptCommandNames: ["devin"],
            PublisherPrefixes: []),
        new(
            Id: "cli:gemini",
            Slug: "gemini",
            Name: "Gemini CLI",
            Role: "Google's Gemini coding CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/@google/gemini-cli/", "/.gemini/", .. T3Tools("gemini")],
            ExcludedPathMarkers: [],
            CommandNames: ["gemini"],
            LocalBinOnlyNames: [],
            ScriptMarkers: ["/@google/gemini-cli/", "/.gemini/", .. T3Tools("gemini")],
            ScriptCommandNames: ["gemini"],
            PublisherPrefixes: []),
        new(
            Id: "cli:droid",
            Slug: "droid",
            Name: "Factory Droid CLI",
            Role: "Factory's coding agent CLI",
            InternetVendor: null,
            HasDesktopApp: false,
            VendorOverride: null,
            Aliases: [],
            PathMarkers: ["/.factory/", .. T3Tools("factory-droid")],
            ExcludedPathMarkers: [],
            CommandNames: [],
            LocalBinOnlyNames: ["droid"],
            ScriptMarkers: ["/.factory/", .. T3Tools("factory-droid")],
            ScriptCommandNames: [],
            PublisherPrefixes: []),
    ];

    public static readonly IReadOnlyDictionary<string, AgentCli> ById =
        All.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);

    public static readonly IReadOnlyDictionary<string, AgentCli> ByAlias =
        All.SelectMany(c => c.Aliases.Select(a => (Alias: a, Cli: c)))
            .ToDictionary(x => x.Alias, x => x.Cli, StringComparer.OrdinalIgnoreCase);

    public static AgentCli? Find(string idOrAlias) =>
        ById.TryGetValue(idOrAlias, out var cli) ? cli
        : ByAlias.TryGetValue(idOrAlias, out cli) ? cli
        : null;

    /// <summary>Whether this executable is a script/shell interpreter whose command line may
    /// identify the coding-agent CLI it runs.</summary>
    public static bool IsInterpreter(string executablePath)
    {
        var stem = StripExtension(FileName(NormalizePath(executablePath)), [".exe"]);
        return InterpreterNames.Contains(stem) || stem.StartsWith("python", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Whether this interpreter is a shared system/user runtime that must never be
    /// added to Windows Firewall rules (unlike an app-private runtime inside T3 Code).</summary>
    public static bool IsSharedInterpreter(string executablePath)
    {
        if (!IsInterpreter(executablePath)) return false;
        var lowered = NormalizePath(executablePath).ToLowerInvariant();
        return !lowered.Contains("/.t3/runtime/", StringComparison.Ordinal)
            && !lowered.Contains("/windowsapps/", StringComparison.Ordinal)
            && !lowered.Contains("/programs/t3code/", StringComparison.Ordinal);
    }

    /// <summary>Splits a Windows command line following Win32 <c>CommandLineToArgvW</c> rules,
    /// returning at most <paramref name="maxArgs"/> arguments.</summary>
    public static List<string> ParseCommandLine(string? commandLine, int maxArgs = 12)
    {
        var result = new List<string>();
        if (string.IsNullOrEmpty(commandLine) || maxArgs <= 0) return result;
        var i = 0;
        var len = commandLine.Length;
        while (i < len && result.Count < maxArgs)
        {
            while (i < len && char.IsWhiteSpace(commandLine[i])) i++;
            if (i >= len) break;

            var sb = new System.Text.StringBuilder();
            var inQuotes = false;
            while (i < len)
            {
                var c = commandLine[i];
                if (c == '\\')
                {
                    var backslashes = 0;
                    while (i < len && commandLine[i] == '\\')
                    {
                        backslashes++;
                        i++;
                    }
                    if (i < len && commandLine[i] == '"')
                    {
                        sb.Append('\\', backslashes / 2);
                        if (backslashes % 2 == 0)
                        {
                            inQuotes = !inQuotes;
                        }
                        else
                        {
                            sb.Append('"');
                        }
                        i++;
                    }
                    else
                    {
                        sb.Append('\\', backslashes);
                    }
                    continue;
                }
                if (c == '"')
                {
                    if (inQuotes && i + 1 < len && commandLine[i + 1] == '"')
                    {
                        sb.Append('"');
                        i += 2;
                    }
                    else
                    {
                        inQuotes = !inQuotes;
                        i++;
                    }
                    continue;
                }
                if (!inQuotes && char.IsWhiteSpace(c)) break;
                sb.Append(c);
                i++;
            }
            result.Add(sb.ToString());
        }
        return result;
    }

    public static HashSet<string> MatchIds(string? path, string? publisher = null, IReadOnlyList<string>? arguments = null)
    {
        var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var normalized = path is null ? null : NormalizePath(path).ToLowerInvariant();
        var interpreter = path is not null && IsInterpreter(path);
        var isWindowsApps = normalized?.Contains("/windowsapps/", StringComparison.Ordinal) == true;
        var isUninstaller = normalized is not null && IsUninstaller(normalized);

        foreach (var cli in All)
        {
            if (!isWindowsApps && !isUninstaller && cli.MatchesPathOrPublisher(normalized, publisher))
            {
                matched.Add(cli.Id);
                continue;
            }
            // Not an interpreter that's itself part of something this CLI leaves out: the
            // node.exe Grok Build ships runs the app's agent host, whose arguments name
            // ~/.grok, and that's the app's, not the Grok CLI.
            if (interpreter && arguments is { Count: > 1 } && !cli.IsExcluded(normalized!) && cli.MatchesArguments(arguments))
            {
                matched.Add(cli.Id);
            }
        }
        return matched;
    }

    /// <summary>Maps a path (and optional publisher/command-line arguments) to its canonical
    /// <c>cli:&lt;slug&gt;</c> ID, resolving symlinks when the file exists and preferring a more
    /// specific CLI over <c>cli:t3</c> when both match.</summary>
    public static string? CanonicalId(string? path, string? publisher = null, IReadOnlyList<string>? arguments = null)
    {
        var candidate = path is null ? null : ResolveLinkIfPresent(path);
        var matches = MatchIds(candidate, publisher, arguments);
        if (matches.Count == 0) return null;
        return matches
            .OrderBy(id => id.Equals("cli:t3", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
            .ThenBy(id => id, StringComparer.OrdinalIgnoreCase)
            .First();
    }

    /// <summary>Scans known Windows install locations and standard bin directories for
    /// <paramref name="cliId"/>, validating each candidate strictly after resolving links.</summary>
    public static CliInstall ScanInstalled(
        string cliId,
        string? userProfile = null,
        string? localAppData = null,
        string? appData = null,
        string? programFiles = null,
        string? commonAppData = null)
    {
        if (!ById.TryGetValue(cliId, out var cli)) return new CliInstall(null, []);

        userProfile ??= Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        localAppData ??= Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        appData ??= Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        programFiles ??= Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        commonAppData ??= Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        var candidates = new List<string>();
        var scanDirs = DedicatedDirectories(cli.Id, userProfile, localAppData, appData, programFiles);
        foreach (var dir in scanDirs)
        {
            EnumerateBounded(dir, maxDepth: 4, candidates);
        }

        var standardDirs = new[]
        {
            CombineIfSet(userProfile, @".local\bin"),
            CombineIfSet(appData, "npm"),
            CombineIfSet(userProfile, @".bun\bin"),
            CombineIfSet(userProfile, @".npm-global\bin"),
            CombineIfSet(userProfile, @".volta\bin"),
            CombineIfSet(userProfile, @".cargo\bin"),
            CombineIfSet(localAppData, @"Microsoft\WinGet\Links"),
            CombineIfSet(userProfile, @"scoop\shims"),
            CombineIfSet(commonAppData, @"chocolatey\bin"),
        }.OfType<string>().ToArray();

        foreach (var dir in standardDirs)
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var name in cli.CommandNames.Concat(cli.ScriptCommandNames).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                AddWithExtensions(dir, name, candidates);
            }
        }

        var localBin = CombineIfSet(userProfile, @".local\bin");
        if (localBin is not null && Directory.Exists(localBin))
        {
            foreach (var name in cli.LocalBinOnlyNames)
            {
                AddWithExtensions(localBin, name, candidates);
            }
        }

        string? primary = null;
        var executables = new List<string>();
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var candidate in candidates)
        {
            if (!File.Exists(candidate) || !seenFiles.Add(candidate)) continue;
            var resolved = ResolveLinkIfPresent(candidate);
            var normalizedResolved = NormalizePath(resolved).ToLowerInvariant();
            if (normalizedResolved.Contains("/windowsapps/", StringComparison.Ordinal) || IsUninstaller(normalizedResolved))
                continue;

            var matched = cli.MatchesPathOrPublisher(normalizedResolved, null);
            if (!matched && IsBatchShim(candidate))
            {
                matched = cli.MatchesShimContent(candidate);
            }
            if (!matched) continue;

            primary ??= candidate;
            if (Firewall.IsExecutable(resolved) && !IsSharedInterpreter(resolved) && seenExes.Add(resolved))
            {
                executables.Add(resolved);
            }
            else if (Firewall.IsExecutable(candidate) && !IsSharedInterpreter(candidate) && seenExes.Add(candidate))
            {
                executables.Add(candidate);
            }
        }

        // Prefer a real .exe over a .cmd shim when both exist.
        if (primary is not null && !Firewall.IsExecutable(primary) && executables.Count > 0)
            primary = executables[0];

        return new CliInstall(primary, executables);
    }

    static IEnumerable<string> DedicatedDirectories(
        string cliId,
        string? userProfile,
        string? localAppData,
        string? appData,
        string? programFiles)
    {
        var dirs = new List<string>();
        void Add(string? root, string rel)
        {
            if (CombineIfSet(root, rel) is { } path && Directory.Exists(path)) dirs.Add(path);
        }

        switch (cliId)
        {
            case "cli:t3":
                Add(localAppData, @"Programs\t3code");
                Add(programFiles, "t3code");
                Add(userProfile, @".t3\bin");
                Add(userProfile, @".t3\runtime");
                Add(userProfile, @".t3\tools");
                break;
            case "cli:claude":
                Add(userProfile, @".local\share\claude\versions");
                var wingetPkgs = CombineIfSet(localAppData, @"Microsoft\WinGet\Packages");
                if (wingetPkgs is not null && Directory.Exists(wingetPkgs))
                {
                    try
                    {
                        foreach (var pkg in Directory.EnumerateDirectories(wingetPkgs, "Anthropic.ClaudeCode_*"))
                            dirs.Add(pkg);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
                break;
            case "cli:codex":
                Add(localAppData, @"Programs\OpenAI\Codex\bin");
                Add(userProfile, @".codex\packages");
                Add(userProfile, @".codex\plugins");
                break;
            case "cli:agy":
                Add(localAppData, @"agy\bin");
                Add(userProfile, @".t3\tools\antigravity-acp");
                break;
            case "cli:cursor-agent":
                Add(localAppData, "cursor-agent");
                Add(userProfile, @".local\share\cursor-agent");
                Add(userProfile, ".cursor-agents");
                break;
            case "cli:grok":
                Add(userProfile, @".grok\agent-host-daemon");
                Add(userProfile, @".grok\build-desktop");
                break;
            case "cli:copilot":
                Add(userProfile, @".copilot\bin");
                break;
            case "cli:kiro":
                Add(userProfile, @".kiro\bin");
                break;
            case "cli:opencode":
                Add(userProfile, @".opencode\bin");
                break;
            case "cli:pi":
                Add(userProfile, @".pi\bin");
                break;
            case "cli:muse":
                Add(userProfile, @".muse\bin");
                break;
            case "cli:fx":
                Add(userProfile, @".fx\bin");
                break;
            case "cli:devin":
                Add(userProfile, @".devin\bin");
                break;
            case "cli:gemini":
                Add(appData, @"npm\node_modules\@google\gemini-cli");
                break;
            case "cli:droid":
                Add(userProfile, @".factory\bin");
                break;
        }
        // The copies T3 Code manages or installs from the ACP registry.
        if (ById.TryGetValue(cliId, out var cli) && !cliId.Equals("cli:t3", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var marker in cli.PathMarkers.Where(m => m.StartsWith("/.t3/tools/", StringComparison.Ordinal)))
            {
                var relative = marker.Trim('/').Replace('/', '\\');
                if (CombineIfSet(userProfile, relative) is { } path && Directory.Exists(path) && !dirs.Contains(path, StringComparer.OrdinalIgnoreCase))
                    dirs.Add(path);
            }
        }
        return dirs;
    }

    static void EnumerateBounded(string dir, int maxDepth, List<string> results)
    {
        if (maxDepth < 0 || !Directory.Exists(dir)) return;
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                var ext = Path.GetExtension(file);
                if (ExecutableExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
                {
                    results.Add(file);
                }
            }
            if (maxDepth == 0) return;
            foreach (var sub in Directory.EnumerateDirectories(dir))
            {
                EnumerateBounded(sub, maxDepth - 1, results);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    static void AddWithExtensions(string dir, string baseName, List<string> results)
    {
        results.Add(Path.Combine(dir, baseName));
        foreach (var ext in ExecutableExtensions)
            results.Add(Path.Combine(dir, baseName + ext));
    }

    static string? CombineIfSet(string? root, string relative) =>
        string.IsNullOrWhiteSpace(root) ? null : Path.Combine(root, relative);

    bool MatchesPathOrPublisher(string? loweredPath, string? publisher)
    {
        if (loweredPath is not null && ExcludedPathMarkers.Any(m => loweredPath.Contains(m.ToLowerInvariant(), StringComparison.Ordinal)))
            return false;

        if (!string.IsNullOrWhiteSpace(publisher)
            && PublisherPrefixes.Any(prefix => publisher.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
        {
            if (loweredPath is null || !IsUninstaller(loweredPath))
                return true;
        }

        if (loweredPath is null) return false;

        if (PathMarkers.Any(marker => loweredPath.Contains(marker.ToLowerInvariant(), StringComparison.Ordinal)))
            return true;

        if (loweredPath.Contains(".app/", StringComparison.Ordinal)) return false;

        var fileName = FileName(loweredPath);
        var stem = StripExtension(fileName, ExecutableExtensions);

        if (CommandNames.Contains(stem, StringComparer.OrdinalIgnoreCase) && IsInStandardBinDir(loweredPath))
            return true;

        if (LocalBinOnlyNames.Contains(stem, StringComparer.OrdinalIgnoreCase)
            && IsInLocalBin(loweredPath, fileName))
            return true;

        return false;
    }

    bool MatchesArguments(IReadOnlyList<string> arguments)
    {
        if (ScriptMarkers.Count == 0 && ScriptCommandNames.Count == 0) return false;
        var afterPreload = false;
        var limit = Math.Min(arguments.Count, 12);
        for (var i = 1; i < limit; i++)
        {
            var arg = arguments[i];
            if (afterPreload)
            {
                afterPreload = false;
                var normalizedPreload = NormalizePath(arg).ToLowerInvariant();
                if (IsExcluded(normalizedPreload)) continue;
                if (MatchesMarkers(normalizedPreload, ScriptMarkers)) return true;
                continue;
            }
            if (PreloadFlags.Contains(arg))
            {
                afterPreload = true;
                continue;
            }
            if (arg.StartsWith('-') || CmdFlags.Contains(arg)) continue;
            if (!arg.Contains('/') && !arg.Contains('\\')) continue;

            var lowered = NormalizePath(arg).ToLowerInvariant();
            if (IsExcluded(lowered)) continue;
            if (MatchesMarkers(lowered, ScriptMarkers)) return true;
            if (!lowered.Contains(".app/", StringComparison.Ordinal) && IsInStandardBinDir(lowered))
            {
                var stem = StripExtension(FileName(lowered), ScriptExtensions);
                if (ScriptCommandNames.Contains(stem, StringComparer.OrdinalIgnoreCase)) return true;
            }
        }
        return false;
    }

    bool MatchesShimContent(string shimPath)
    {
        if (ScriptMarkers.Count == 0) return false;
        try
        {
            using var stream = File.OpenRead(shimPath);
            using var reader = new StreamReader(stream);
            var buffer = new char[4096];
            var read = reader.Read(buffer, 0, buffer.Length);
            if (read <= 0) return false;
            var content = NormalizePath(new string(buffer, 0, read)).ToLowerInvariant();
            return MatchesMarkers(content, ScriptMarkers) && !ExcludedPathMarkers.Any(m => content.Contains(m.ToLowerInvariant(), StringComparison.Ordinal));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    bool IsExcluded(string lowered) =>
        ExcludedPathMarkers.Any(m => lowered.Contains(m.ToLowerInvariant(), StringComparison.Ordinal));

    static bool MatchesMarkers(string lowered, IReadOnlyList<string> markers) =>
        markers.Any(m => lowered.Contains(m.ToLowerInvariant(), StringComparison.Ordinal));

    static bool IsInStandardBinDir(string loweredPath) =>
        StandardBinDirMarkers.Any(m => loweredPath.Contains(m, StringComparison.Ordinal));

    static bool IsInLocalBin(string loweredPath, string fileName) =>
        loweredPath.EndsWith("/.local/bin/" + fileName, StringComparison.Ordinal);

    static bool IsUninstaller(string loweredPath) =>
        FileName(loweredPath).StartsWith("uninstall", StringComparison.OrdinalIgnoreCase);

    static bool IsBatchShim(string path)
    {
        var ext = Path.GetExtension(path);
        return ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase);
    }

    static string NormalizePath(string path) => path.Replace('\\', '/');

    static string FileName(string normalizedPath)
    {
        var slash = normalizedPath.LastIndexOf('/');
        return slash >= 0 ? normalizedPath[(slash + 1)..] : normalizedPath;
    }

    static string StripExtension(string fileName, IReadOnlyList<string> extensions)
    {
        foreach (var ext in extensions)
        {
            if (fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return fileName[..^ext.Length];
        }
        return fileName;
    }

    static string ResolveLinkIfPresent(string path)
    {
        try
        {
            if (!File.Exists(path)) return path;
            var target = File.ResolveLinkTarget(path, returnFinalTarget: true);
            return target?.FullName ?? path;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return path;
        }
    }
}
