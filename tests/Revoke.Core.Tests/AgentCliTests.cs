using Xunit;

namespace Revoke.Core.Tests;

public class AgentCliTests
{
    [Fact]
    public void CatalogContainsAllFifteenExpectedClisWithUniqueIds()
    {
        var ids = AgentCli.All.Select(c => c.Id).ToList();
        Assert.Equal(15, ids.Count);
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        string[] expected =
        [
            "cli:t3", "cli:claude", "cli:codex", "cli:agy", "cli:cursor-agent",
            "cli:grok", "cli:copilot", "cli:kiro", "cli:opencode", "cli:pi",
            "cli:muse", "cli:fx", "cli:devin", "cli:gemini", "cli:droid",
        ];
        Assert.Equal(expected.Order(), ids.Order());
        Assert.Equal("cli:t3", AgentCli.Find("com.t3tools.t3code")?.Id);
        Assert.Equal("cli:claude", AgentCli.Find("com.anthropic.claude-code")?.Id);
        Assert.Equal("cli:codex", AgentCli.Find("cli:codex")?.Id);
    }

    [Theory]
    [InlineData(@"C:\Users\dev\.t3\bin\t3.cmd", null, "cli:t3")]
    [InlineData(@"C:\Users\dev\.t3\runtime\versions\0.1.18\t3.exe", null, "cli:t3")]
    [InlineData(@"C:\Users\dev\.t3\tools\cloudflared\2026.12.2\win32-x64\cloudflared.exe", null, "cli:t3")]
    [InlineData(@"C:\Users\dev\.t3\tools\amp-acp\0.14.0\amp-acp.exe", null, "cli:t3")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\t3code\T3 Code (Beta).exe", "T3 Tools Inc", "cli:t3")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\t3code\resources\resource-monitor\t3-resource-monitor.exe", "T3 Tools Inc", "cli:t3")]
    [InlineData(@"C:\Users\dev\.local\share\claude\versions\2.1.358\claude.exe", null, "cli:claude")]
    [InlineData(@"C:\Users\dev\.local\bin\claude.exe", null, "cli:claude")]
    [InlineData(@"C:\Users\dev\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe", null, "cli:claude")]
    [InlineData(@"C:\Users\dev\.local\bin\claude-agent-acp.cmd", null, "cli:claude")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe", null, "cli:codex")]
    [InlineData(@"C:\Users\dev\.codex\packages\standalone\releases\0.180.0\bin\codex-code-mode-host.exe", null, "cli:codex")]
    [InlineData(@"C:\Users\dev\AppData\Roaming\npm\node_modules\@agentclientprotocol\codex-acp\bin\codex-acp.cmd", null, "cli:codex")]
    [InlineData(@"C:\Users\dev\AppData\Local\agy\bin\agy.exe", null, "cli:agy")]
    [InlineData(@"C:\Users\dev\.t3\tools\antigravity-acp\win32-x64\versions\1.6.2\antigravity.exe", null, "cli:agy")]
    [InlineData(@"C:\Users\dev\.local\bin\agy.exe", null, "cli:agy")]
    [InlineData(@"C:\Users\dev\.local\share\cursor-agent\versions\1.0\cursor-agent.exe", null, "cli:cursor-agent")]
    [InlineData(@"C:\Users\dev\.local\bin\cursor-agent.cmd", null, "cli:cursor-agent")]
    [InlineData(@"C:\Users\dev\.local\bin\grok.exe", null, "cli:grok")]
    [InlineData(@"C:\Users\dev\.grok\agent-host-daemon\bin\grok-cli.exe", null, "cli:grok")]
    [InlineData(@"C:\Users\dev\.local\bin\copilot.exe", null, "cli:copilot")]
    [InlineData(@"C:\Users\dev\.copilot\bin\copilot.exe", null, "cli:copilot")]
    [InlineData(@"C:\Users\dev\.local\bin\kiro-cli.exe", null, "cli:kiro")]
    [InlineData(@"C:\Users\dev\.kiro\bin\kiro-cli.exe", null, "cli:kiro")]
    [InlineData(@"C:\Users\dev\.opencode\bin\opencode.exe", null, "cli:opencode")]
    [InlineData(@"C:\Users\dev\.local\bin\opencode.exe", null, "cli:opencode")]
    [InlineData(@"C:\Users\dev\AppData\Roaming\npm\node_modules\@mariozechner\pi-coding-agent\dist\cli.js", null, "cli:pi")]
    [InlineData(@"C:\Users\dev\.pi\bin\pi.exe", null, "cli:pi")]
    [InlineData(@"C:\Users\dev\.local\bin\pi-acp.cmd", null, "cli:pi")]
    [InlineData(@"C:\Users\dev\.local\bin\muse.exe", null, "cli:muse")]
    [InlineData(@"C:\Users\dev\.local\bin\fx.exe", null, "cli:fx")]
    [InlineData(@"C:\Users\dev\.fx\bin\fx.exe", null, "cli:fx")]
    [InlineData(@"C:\Users\dev\.local\bin\devin.exe", null, "cli:devin")]
    [InlineData(@"C:\Users\dev\.local\bin\gemini.cmd", null, "cli:gemini")]
    [InlineData(@"C:\Users\dev\.local\bin\droid.exe", null, "cli:droid")]
    [InlineData(@"C:\Users\dev\.factory\bin\droid.exe", null, "cli:droid")]
    public void MatchesEveryCliByWindowsPathOrPublisher(string path, string? publisher, string expected)
    {
        Assert.Equal(expected, AgentCli.CanonicalId(path, publisher));
    }

    [Fact]
    public void ParsesWindowsCommandLines()
    {
        Assert.Equal(
            ["node", "--require", @"C:\Program Files\T3 Code\compileCache.cjs", @"C:\Program Files\T3 Code\bin.mjs"],
            AgentCli.ParseCommandLine("\"node\" --require \"C:\\Program Files\\T3 Code\\compileCache.cjs\" \"C:\\Program Files\\T3 Code\\bin.mjs\""));
        Assert.Equal(
            ["cmd.exe", "/c", @"C:\Users\dev\AppData\Roaming\npm\copilot.cmd", "arg with \"quotes\""],
            AgentCli.ParseCommandLine("cmd.exe /c \"C:\\Users\\dev\\AppData\\Roaming\\npm\\copilot.cmd\" \"arg with \\\"quotes\\\"\""));
        Assert.Equal(["a", "b"], AgentCli.ParseCommandLine("a b c d", maxArgs: 2));
        Assert.Empty(AgentCli.ParseCommandLine(""));
        Assert.Empty(AgentCli.ParseCommandLine(null));
    }

    [Fact]
    public void MatchesInterpretedCliScriptsAndRejectsFlagsAndPreloads()
    {
        Assert.True(AgentCli.IsInterpreter(@"C:\Program Files\nodejs\node.exe"));
        Assert.True(AgentCli.IsInterpreter(@"C:\Windows\System32\cmd.exe"));
        Assert.True(AgentCli.IsInterpreter(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        Assert.True(AgentCli.IsInterpreter(@"C:\Users\dev\AppData\Local\Programs\Python\Python312\python.exe"));
        Assert.False(AgentCli.IsInterpreter(@"C:\Users\dev\AppData\Local\agy\bin\agy.exe"));

        Assert.True(AgentCli.IsSharedInterpreter(@"C:\Program Files\nodejs\node.exe"));
        Assert.True(AgentCli.IsSharedInterpreter(@"C:\Windows\System32\cmd.exe"));
        Assert.False(AgentCli.IsSharedInterpreter(@"C:\Users\dev\.t3\runtime\node.exe"));
        Assert.False(AgentCli.IsSharedInterpreter(@"C:\Users\dev\AppData\Local\Programs\t3code\T3 Code (Beta).exe"));
        Assert.False(AgentCli.IsSharedInterpreter(@"C:\Users\dev\AppData\Local\agy\bin\agy.exe"));

        Assert.Equal("cli:copilot", AgentCli.CanonicalId(
            @"C:\Program Files\nodejs\node.exe",
            arguments: ["node", @"C:\Users\dev\AppData\Roaming\npm\copilot.js"]));
        Assert.Equal("cli:pi", AgentCli.CanonicalId(
            @"C:\Program Files\nodejs\node.exe",
            arguments: ["node", @"C:\project\node_modules\.bin\pi"]));
        Assert.Equal("cli:codex", AgentCli.CanonicalId(
            @"C:\Program Files\nodejs\node.exe",
            arguments: ["node", @"C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js"]));
        Assert.Equal("cli:t3", AgentCli.CanonicalId(
            @"C:\Users\dev\AppData\Local\Programs\t3code\T3 Code (Beta).exe",
            arguments: ["T3 Code (Beta).exe", "--require", @"C:\Users\dev\AppData\Local\Programs\t3code\resources\app.asar\apps\desktop\dist-electron\compileCache.cjs",
                        @"C:\Users\dev\AppData\Local\Programs\t3code\resources\server.asar\apps\server\dist\bin.mjs"]));
        Assert.Equal("cli:copilot", AgentCli.CanonicalId(
            @"C:\Windows\System32\cmd.exe",
            arguments: ["cmd.exe", "/c", @"C:\Users\dev\AppData\Roaming\npm\copilot.cmd"]));

        // Flags and unrelated scripts must not match.
        Assert.Null(AgentCli.CanonicalId(
            @"C:\Program Files\nodejs\node.exe",
            arguments: ["node", @"C:\project\app.js", "--agent=codex", "claude"]));
        Assert.Null(AgentCli.CanonicalId(
            @"C:\Program Files\nodejs\node.exe",
            arguments: ["node", "--require", @"C:\Users\dev\AppData\Roaming\npm\codex.js", @"C:\project\app.js"]));
    }

    [Theory]
    [InlineData(@"C:\Program Files\scoop\apps\fx\current\fx.exe")]
    [InlineData(@"C:\Users\dev\AppData\Roaming\npm\pi.cmd")]
    [InlineData(@"C:\Users\dev\.local\bin\pi.exe")]
    [InlineData(@"C:\Program Files\cursor\resources\app\bin\grok-build.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\Antigravity\Antigravity.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\t3code\Uninstall T3 Code (Beta).exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\t3code-dev\T3 Code (Dev).exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\OpenCode Desktop\OpenCode.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.358\claude.exe")]
    [InlineData(@"C:\Users\dev\AppData\Roaming\Claude\claude-code\2.1.284\claude.exe")]
    [InlineData(@"C:\Stage\fixtures\antigravity\app-1.0.0\AntigravityProbe.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\OpenAI.Codex_26.1218.6710.0_x64__2p2nqsd0c76g0\app\resources\codex.exe")]
    [InlineData(@"C:\Windows\System32\curl.exe")]
    public void RejectsUnrelatedToolsDesktopBundlesAndInternalHelpers(string path)
    {
        Assert.Null(AgentCli.CanonicalId(path));
    }

    [Fact]
    public void ScansInstalledClisStrictlyInTempHome()
    {
        var root = Directory.CreateTempSubdirectory("revoke-cli-scan-");
        try
        {
            string Make(string relative, string content = "")
            {
                var full = Path.Combine(root.FullName, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                File.WriteAllText(full, content);
                return full;
            }

            var agy = Make(@"AppData\Local\agy\bin\agy.exe");
            var codex = Make(@"AppData\Local\Programs\OpenAI\Codex\bin\codex.exe");
            var t3 = Make(@"home\.t3\bin\t3.cmd", "@echo off\n");
            var t3Exe = Make(@"AppData\Local\Programs\t3code\T3 Code (Beta).exe");
            _ = Make(@"AppData\Local\Programs\t3code\Uninstall T3 Code (Beta).exe");
            _ = Make(@"home\.local\bin\pi.exe");
            var piShim = Make(@"AppData\Roaming\npm\pi.cmd", "@node \"%~dp0\\node_modules\\@mariozechner\\pi-coding-agent\\dist\\cli.js\" %*");

            var agyScan = AgentCli.ScanInstalled("cli:agy",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.Equal(agy, agyScan.PrimaryPath);
            Assert.Equal([agy], agyScan.Executables);

            var codexScan = AgentCli.ScanInstalled("cli:codex",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.Equal(codex, codexScan.PrimaryPath);
            Assert.Equal([codex], codexScan.Executables);

            var t3Scan = AgentCli.ScanInstalled("cli:t3",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.NotNull(t3Scan.PrimaryPath);
            Assert.Contains(t3Exe, t3Scan.Executables);
            Assert.DoesNotContain(t3Scan.Executables, p => p.Contains("Uninstall", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(t3, t3Scan.Executables);

            var piScan = AgentCli.ScanInstalled("cli:pi",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.Equal(piShim, piScan.PrimaryPath);
            Assert.Empty(piScan.Executables);

            // Extensionless data/metadata files inside .grok must not count as an installed CLI.
            _ = Make(@"home\.grok\agent-host-daemon\cursor_agent_stores\u1\.sync\root-id", "metadata");
            var grokScan = AgentCli.ScanInstalled("cli:grok",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.Null(grokScan.PrimaryPath);
            Assert.Empty(grokScan.Executables);

            // Real ~/.local/bin/fx.exe matches, while bare ~/.local/bin/pi.exe does not.
            var fx = Make(@"home\.local\bin\fx.exe");
            var fxScan = AgentCli.ScanInstalled("cli:fx",
                Path.Combine(root.FullName, "home"),
                Path.Combine(root.FullName, "AppData", "Local"),
                Path.Combine(root.FullName, "AppData", "Roaming"),
                Path.Combine(root.FullName, "pf"),
                Path.Combine(root.FullName, "pdata"));
            Assert.Equal(fx, fxScan.PrimaryPath);
            Assert.Equal([fx], fxScan.Executables);
        }
        finally
        {
            root.Delete(recursive: true);
        }
    }
}
