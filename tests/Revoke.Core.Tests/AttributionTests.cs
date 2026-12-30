using Xunit;

namespace Revoke.Core.Tests;

public class AppFolderTests
{
    static readonly HashSet<string> Shared = new(StringComparer.Ordinal)
    {
        @"c:\users\dev", @"c:\users\dev\appdata\local", @"c:\users\dev\appdata\local\programs",
        @"c:\users\dev\downloads", @"c:\program files", @"c:\windows",
    };

    [Theory]
    // Grok Build's agent host runs detached on the node.exe the app ships.
    [InlineData(@"c:\program files\cursor\resources\app\resources\helpers\node.exe", @"c:\program files\cursor\cursor.exe", true)]
    [InlineData(@"c:\users\dev\appdata\local\programs\antigravity\resources\bin\language_server.exe", @"c:\users\dev\appdata\local\programs\antigravity\antigravity.exe", true)]
    [InlineData(@"c:\users\dev\appdata\local\app\*\resources\helper.exe", @"c:\users\dev\appdata\local\app\*\app.exe", true)]
    // Beside the app rather than inside its folder, or somewhere else altogether.
    [InlineData(@"c:\program files\cursor\other.exe", @"c:\program files\cursor\cursor.exe", false)]
    [InlineData(@"c:\program files\cursor-tools\bin\tool.exe", @"c:\program files\cursor\cursor.exe", false)]
    [InlineData(@"c:\program files\vscodium\resources\helper.exe", @"c:\program files\cursor\cursor.exe", false)]
    // An app in a folder many apps share owns nothing below it.
    [InlineData(@"c:\program files\cursor\cursor.exe", @"c:\program files\agent.exe", false)]
    [InlineData(@"c:\users\dev\appdata\local\programs\other\other.exe", @"c:\users\dev\appdata\local\programs\agent.exe", false)]
    [InlineData(@"c:\users\dev\downloads\tools\tool.exe", @"c:\users\dev\downloads\agent.exe", false)]
    [InlineData(@"c:\tools\bin\tool.exe", @"c:\agent.exe", false)]
    public void TellsAProgramInsideAnAppsFolder(string helper, string app, bool expected) =>
        Assert.Equal(expected, Model.IsInside(helper, app, Shared));
}

public class BorrowedProgramTests
{
    static readonly Client Codex = Client.Cli("cli:codex");
    static readonly Client ChatGpt = Client.Package("OpenAI.Codex_2p2nqsd0c76g0");

    static Proc Proc(uint pid, uint parent, long started) => new(pid, parent, $"p{pid}.exe", $@"C:\programs\p{pid}.exe", null, started);

    static Client? ClientOf(Proc proc) => proc.Pid switch { 20 => Codex, 30 or 31 => ChatGpt, _ => null };

    static Dictionary<uint, Proc> ById(params Proc[] procs) => procs.ToDictionary(p => p.Pid);

    [Fact]
    public void APackagesProgramCountsForTheCliThatStartedIt()
    {
        // T3 Code's server -> codex.exe -> the node_repl.exe ChatGPT ships.
        var repl = Proc(30, 20, 300);
        Assert.Equal(Codex, Model.BorrowedBy(repl, ById(Proc(10, 1, 100), Proc(20, 10, 200), repl), ClientOf));
        // Through a program of the package's own, or one that's nobody's.
        var deeper = Proc(31, 30, 400);
        Assert.Equal(Codex, Model.BorrowedBy(deeper, ById(Proc(20, 10, 200), repl, deeper), ClientOf));
        var throughShell = Proc(30, 15, 300);
        Assert.Equal(Codex, Model.BorrowedBy(throughShell, ById(Proc(20, 10, 200), Proc(15, 20, 250), throughShell), ClientOf));
    }

    [Fact]
    public void APackagesProgramStartedByAnythingElseStaysThePackages()
    {
        // From the Start menu or a terminal: nothing above it is a coding-agent CLI.
        var repl = Proc(30, 5, 300);
        Assert.Null(Model.BorrowedBy(repl, ById(Proc(5, 1, 100), repl), ClientOf));
        // Its parent has ended.
        Assert.Null(Model.BorrowedBy(Proc(30, 20, 300), ById(Proc(30, 20, 300)), ClientOf));
        // The ID that started it belongs to a later process now, which didn't.
        var reused = Proc(30, 20, 300);
        Assert.Null(Model.BorrowedBy(reused, ById(Proc(20, 10, 900), reused), ClientOf));
        // A process that names itself as its parent ends the walk.
        var loop = Proc(30, 30, 300);
        Assert.Null(Model.BorrowedBy(loop, ById(loop), ClientOf));
    }
}
