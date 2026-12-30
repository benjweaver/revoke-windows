using Xunit;

namespace Revoke.Core.Tests;

public class ScheduledTasksTests
{
    const string User = @"PC\dev";
    const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const string Windows = @"C:\Windows";

    /// <summary>The task "t3 service install" registers, as T3 Code 0.1.18 writes it.</summary>
    static string T3ServiceTask(string userId) => $"""
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo>
            <Description>T3 Code server</Description>
          </RegistrationInfo>
          <Triggers>
            <LogonTrigger>
              <UserId>{userId}</UserId>
            </LogonTrigger>
            <TimeTrigger>
              <StartBoundary>2000-01-01T00:00:00</StartBoundary>
              <Repetition>
                <Interval>PT1M</Interval>
              </Repetition>
            </TimeTrigger>
          </Triggers>
          <Principals>
            <Principal id="Author">
              <UserId>{userId}</UserId>
              <LogonType>InteractiveToken</LogonType>
              <RunLevel>LeastPrivilege</RunLevel>
            </Principal>
          </Principals>
          <Settings>
            <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
            <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
            <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
            <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
            <Priority>5</Priority>
          </Settings>
          <Actions Context="Author">
            <Exec>
              <Command>%SystemRoot%\System32\conhost.exe</Command>
              <Arguments>--headless "C:\Users\dev\.t3\runtime\launcher\t3.exe" "__service-launcher" "--base-dir" "C:\Users\dev\.t3" "--log-file" "C:\Users\dev\.t3\userdata\logs\boot-service.log" "--service-unit" "t3code-task.xml"</Arguments>
              <WorkingDirectory>C:\Users\dev</WorkingDirectory>
            </Exec>
          </Actions>
        </Task>
        """;

    static string TaskFor(string principal, string action) => $"""
        <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <Principals>
            <Principal id="Author">
              {principal}
            </Principal>
          </Principals>
          <Actions Context="Author">
            {action}
          </Actions>
        </Task>
        """;

    /// <summary>T3 Code's service runs its launcher through conhost, which is Windows'. The
    /// task is T3 Code's all the same.</summary>
    [Fact]
    public void ReadsT3CodesServiceTaskAsT3Codes()
    {
        var task = ScheduledTasks.Parse(@"\t3code-PC-dev", T3ServiceTask(User), enabled: true, User, Sid);
        Assert.NotNull(task);
        Assert.Equal(@"\t3code-PC-dev", task.Path);
        Assert.True(task.Enabled);
        Assert.Equal(Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\conhost.exe"), task.Program);
        Assert.Equal(Client.Cli("cli:t3"), ScheduledTasks.ClientOf(@"C:\Windows\System32\conhost.exe", task.Arguments, Windows));
    }

    /// <summary>Task Scheduler names the user by SID once a task is registered, and by
    /// name, with or without the PC's, in what an app hands it.</summary>
    [Theory]
    [InlineData(Sid)]
    [InlineData(@"pc\DEV")]
    [InlineData("dev")]
    public void ReadsThisUsersTasksHoweverTheUserIsNamed(string userId) =>
        Assert.NotNull(ScheduledTasks.Parse(@"\task", T3ServiceTask(userId), enabled: false, User, Sid));

    /// <summary>A task that runs as someone else, as SYSTEM, or elevated isn't this user's
    /// to switch off, and one with nothing to run starts no app.</summary>
    [Theory]
    [InlineData("<UserId>S-1-5-21-1111111111-2222222222-3333333333-1002</UserId><RunLevel>LeastPrivilege</RunLevel>", @"<Exec><Command>C:\Tools\agent.exe</Command></Exec>")]
    [InlineData("<UserId>S-1-5-18</UserId>", @"<Exec><Command>C:\Tools\agent.exe</Command></Exec>")]
    [InlineData("<GroupId>S-1-5-32-545</GroupId>", @"<Exec><Command>C:\Tools\agent.exe</Command></Exec>")]
    [InlineData("<UserId>" + Sid + "</UserId><RunLevel>HighestAvailable</RunLevel>", @"<Exec><Command>C:\Tools\agent.exe</Command></Exec>")]
    [InlineData("<UserId>" + Sid + "</UserId>", "<ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler>")]
    [InlineData("<UserId>" + Sid + "</UserId>", "<Exec><Command> </Command></Exec>")]
    public void LeavesOutTasksThisUserCantSwitchOrThatRunNothing(string principal, string action) =>
        Assert.Null(ScheduledTasks.Parse(@"\task", TaskFor(principal, action), enabled: true, User, Sid));

    [Fact]
    public void LeavesOutATaskItCantRead() =>
        Assert.Null(ScheduledTasks.Parse(@"\task", "<Task", enabled: true, User, Sid));

    [Fact]
    public void ReadsAQuotedProgramAndItsArguments()
    {
        var task = ScheduledTasks.Parse(@"\Folder\Agent", TaskFor($"<UserId>{Sid}</UserId>",
            "<Exec><Command>\"C:\\Tools\\My Agent\\agent.exe\"</Command><Arguments>serve --port 4000</Arguments></Exec>"), enabled: false, User, Sid);
        Assert.Equal(new ScheduledTask(@"\Folder\Agent", @"C:\Tools\My Agent\agent.exe", "serve --port 4000", false), task);
    }

    /// <summary>The app a task starts: a known CLI by its path or its script, a desktop
    /// program by its own path, and the program a Windows host is handed.</summary>
    [Theory]
    [InlineData(@"C:\Users\dev\.t3\runtime\launcher\t3.exe", "__service-launcher", "cli:t3")]
    [InlineData(@"C:\Windows\System32\cmd.exe", @"/d /c ""C:\Users\dev\.t3\bin\t3.cmd"" serve", "cli:t3")]
    [InlineData(@"C:\Program Files\nodejs\node.exe", @"""C:\Users\dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js"" app-server", "cli:codex")]
    [InlineData(@"C:\Users\dev\.local\bin\claude.exe", "daemon", "cli:claude")]
    [InlineData(@"C:\Windows\System32\conhost.exe", @"--headless ""C:\Users\dev\.opencode\bin\opencode.exe"" serve", "cli:opencode")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\Syncthing\stctl.exe", "--start", @"exe:c:\users\dev\appdata\local\programs\syncthing\stctl.exe")]
    [InlineData(@"C:\Windows\System32\conhost.exe", @"--headless ""C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe"" --tunnel", @"exe:c:\users\dev\appdata\local\programs\cursor\cursor.exe")]
    [InlineData("C:/Program Files/Agent/agent.exe", "--background", @"exe:c:\program files\agent\agent.exe")]
    [InlineData(@"C:\Windows\System32\conhost.exe", @"--headless ""C:/Program Files/Agent/agent.exe""", @"exe:c:\program files\agent\agent.exe")]
    public void FindsTheAppATaskStarts(string program, string arguments, string expected) =>
        Assert.Equal(expected, ScheduledTasks.ClientOf(program, arguments, Windows)?.Key);

    /// <summary>A task that only runs something of Windows' own starts no app.</summary>
    [Theory]
    [InlineData(@"C:\Windows\explorer.exe", "/NoUACCheck")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", @"-NoProfile -File ""C:\Users\dev\scripts\backup.ps1""")]
    [InlineData(@"C:\Windows\System32\cmd.exe", @"/c ""C:\Windows\System32\PING.EXE"" -n 1 127.0.0.1")]
    [InlineData("agent.exe", "serve")]
    public void FindsNoAppInATaskThatRunsOnlyWindowsOwnPrograms(string program, string arguments) =>
        Assert.Null(ScheduledTasks.ClientOf(program, arguments, Windows));

    /// <summary>The Startup switch says how an app starts by itself: opening at sign-in,
    /// or in the background from a scheduled task, which comes back after a stop.</summary>
    [Fact]
    public void SaysWhenAScheduledTaskStartsTheApp()
    {
        Assert.Equal("T3 Code has no startup entry.", Model.StartupHelp("T3 Code", 0, 0, [], 0));
        Assert.Equal("Claude opens when you sign in. Switch off to stop that.", Model.StartupHelp("Claude", 1, 1, [], 0));
        Assert.Equal("Claude doesn't open when you sign in. Switch on to let it again.", Model.StartupHelp("Claude", 1, 0, [], 0));
        Assert.Equal(
            "Windows starts T3 Code in the background with a scheduled task (t3code-PC-dev), at sign-in or on a timer, even after it's stopped. Switch off to disable the task.",
            Model.StartupHelp("T3 Code", 1, 1, ["t3code-PC-dev"], 1));
        Assert.Equal(
            "T3 Code's scheduled task (t3code-PC-dev) is switched off. Switch on to let Windows start it in the background again.",
            Model.StartupHelp("T3 Code", 1, 0, ["t3code-PC-dev"], 0));
        Assert.Equal(
            "Agent opens when you sign in, and Windows also starts it in the background with a scheduled task (agent-serve). Switch off to stop both.",
            Model.StartupHelp("Agent", 2, 2, ["agent-serve"], 1));
        Assert.Equal(
            "Agent opens when you sign in. Switch off to stop that.",
            Model.StartupHelp("Agent", 2, 1, ["agent-serve"], 0));
        Assert.Equal(
            "Windows starts Agent in the background with scheduled tasks (one and two), at sign-in or on a timer, even after it's stopped. Switch off to disable the tasks.",
            Model.StartupHelp("Agent", 2, 2, ["one", "two"], 2));
    }
}
