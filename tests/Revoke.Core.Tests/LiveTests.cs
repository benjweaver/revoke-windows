using System.Diagnostics;
using System.ServiceProcess;
using Xunit;

namespace Revoke.Core.Tests;

/// <summary>Tests against this PC. They only read, except for stopping processes they start.</summary>
[Collection("Processes")]
public class LiveTests(ITestOutputHelper output)
{
    /// <summary>Stops a real process tree: cmd, and the ping it starts.</summary>
    [Fact]
    public void StopsAProcessAndWhatItStarted()
    {
        // Revoke never stops itself, even when asked to stop its own tree.
        var me = Processes.List().Single(p => p.Pid == (uint)Environment.ProcessId);
        var (none, noErrors) = Processes.KillTree([me], me.Pid);
        Assert.Equal(0, none);
        Assert.Empty(noErrors);

        using var parent = Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 60 127.0.0.1 > nul") { CreateNoWindow = true })!;
        Proc? child = null;
        for (var i = 0; i < 50 && child is null; i++)
        {
            var procs = Processes.List();
            var below = Processes.Descendants(procs, new HashSet<uint> { (uint)parent.Id });
            child = procs.FirstOrDefault(p => below.Contains(p.Pid) && p.Name.Equals("PING.EXE", StringComparison.OrdinalIgnoreCase));
            if (child is null) Thread.Sleep(100);
        }
        Assert.NotNull(child);

        var root = Processes.List().Single(p => p.Pid == (uint)parent.Id);
        var (killed, errors) = Processes.KillTree([root], (uint)Environment.ProcessId);
        Assert.Empty(errors);
        Assert.True(killed >= 2, $"killed {killed}");
        parent.WaitForExit();
        Assert.DoesNotContain(Processes.List(), p => p.Pid == child.Pid && p.Started == child.Started);
    }

    /// <summary>The quick look at packages names the same ones the full read finds, or the
    /// model would read them all every minute, or miss a change.</summary>
    [Fact]
    public void NamesThePackagesItReads() =>
        Assert.True(Packages.FullNames().SetEquals(Packages.Installed().Select(p => p.FullName)));

    /// <summary>Whether each service runs, as the service manager says, and not for one that
    /// isn't there.</summary>
    [Fact]
    public void ReadsWhetherServicesRun()
    {
        var all = ServiceController.GetServices();
        var services = all.Select(s => new Service(s.ServiceName, s.DisplayName, Client.Package("test"), "", 3, false)).ToList();
        services.Add(new Service($"revoke-test-{Guid.NewGuid():N}", "", Client.Package("test"), "", 3, true));
        var read = Services.WithStatus(services);
        Assert.Contains(read, s => s.Name == "RpcSs" && s.Running);
        Assert.False(read[^1].Running);
        // A service can start or stop meanwhile, so any that differ are asked about again.
        var differ = read.SkipLast(1).Where(s => s.Running != Running(s.Name)).ToList();
        Assert.All(Services.WithStatus(differ), s => Assert.Equal(Running(s.Name), s.Running));
        foreach (var service in all) service.Dispose();

        static bool Running(string name)
        {
            using var controller = new ServiceController(name);
            return controller.Status != ServiceControllerStatus.Stopped;
        }
    }

    /// <summary>The listing says what each process runs and when it started, the second time
    /// too, when it remembers processes it has seen rather than opening them again.</summary>
    [Fact]
    public void ListsProcessesWithTheirProgramsAndStartTimes()
    {
        using var me = Process.GetCurrentProcess();
        foreach (var listed in new[] { Processes.List(), Processes.List() })
        {
            var self = listed.Single(p => p.Pid == (uint)me.Id);
            Assert.Equal(Environment.ProcessPath, self.Path, ignoreCase: true);
            Assert.Equal(Path.GetFileName(Environment.ProcessPath), self.Name, ignoreCase: true);
            Assert.Equal(new DateTimeOffset(me.StartTime), Processes.Time(self.Started));
            Assert.Contains(listed, p => p.Pid == self.Parent);
            Assert.Contains(listed, p => p.Pid == 4 && p.Name == "System");
        }
    }

    /// <summary>
    /// The Running switch, end to end, on a stand-in app: a copy of ping.exe under a name
    /// of its own, watched by a throwaway settings file. Nothing else is watched, so
    /// nothing else can be stopped.
    /// </summary>
    [Fact]
    public void RevokingRunningStopsAWatchedApp()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var previous = Settings.FilePath;
        var previousLog = Log.FilePath;
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        // What the test does goes in a log of its own, not the person's.
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-standin.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            using var standIn = Process.Start(new ProcessStartInfo(exe, "-n 60 127.0.0.1") { CreateNoWindow = true })!;
            var client = Client.FromPath(exe);

            try
            {
                // Watch only the stand-in. Unwatching an app can bring its helpers up as rows
                // of their own (the stand-in is one of Claude's, since Claude Code ran this
                // test), so this repeats until only the stand-in is left.
                var settings = new Settings { Added = [client.Key] };
                var model = new Model(settings);
                for (var i = 0; i < 5 && model.Snapshot.Watched.Any(r => r.Client != client); i++)
                {
                    foreach (var row in model.Snapshot.Watched.Where(r => r.Client != client)) settings.Removed.Add(row.Client.Key);
                    model.Refresh();
                }
                string Rows() => string.Join("; ", model.Snapshot.Watched.Select(r => $"{r.Name} running={r.IsOn(Pane.Running)} procs={r.Processes}"));
                output.WriteLine($"watched: {Rows()}");
                Assert.True(model.Snapshot.Watched.Select(r => r.Client).SequenceEqual([client]), $"watched: {Rows()}");
                Assert.True(model.Snapshot.Watched[0].IsOn(Pane.Running), $"watched: {Rows()}");

                var activity = model.Revoke([client], [Pane.Running], null, allowAdmin: false);
                output.WriteLine($"{activity.Text}; after: {Rows()}");
                Assert.False(activity.IsError, activity.Text);
                Assert.True(standIn.WaitForExit(2000), "the stand-in is still running");
                Assert.False(model.RowFor(client)?.IsOn(Pane.Running) ?? false, $"after: {Rows()}");
            }
            finally
            {
                if (!standIn.HasExited) standIn.Kill();
            }
        }
        finally
        {
            Settings.FilePath = previous;
            Log.FilePath = previousLog;
            for (var i = 0; i < 20; i++)
            {
                try { folder.Delete(recursive: true); break; }
                catch (UnauthorizedAccessException) { Thread.Sleep(100); }
                catch (IOException) { Thread.Sleep(100); }
            }
        }
    }

    /// <summary>
    /// The installed helper, end to end: the pipe, the check that it's the real service,
    /// the policy, and running the script as SYSTEM. Every request is harmless: removing
    /// blocks for an app that doesn't exist, and two the helper has to decline.
    /// </summary>
    [Fact]
    public void TheInstalledHelperMakesAllowedChangesAndDeclinesTheRest()
    {
        Assert.SkipUnless(Helper.IsInstalled, "The helper isn't installed.");
        List<ElevatedOp> ops =
        [
            new ElevatedOp.RemoveBlocks("exe:c:\\revoke-probe\\does-not-exist.exe"),
            new ElevatedOp.StopService("EventLog"),
            new ElevatedOp.SetRuleEnabled("{00000000-0000-0000-0000-000000000000}", true),
        ];
        var watch = Stopwatch.StartNew();
        var reply = Helper.Send(ops);
        output.WriteLine($"reply in {watch.ElapsedMilliseconds} ms: error={reply?.Error ?? "none"}, declined=[{string.Join(", ", reply?.Rejected ?? [])}]");
        Assert.NotNull(reply);
        Assert.Null(reply.Error);
        Assert.Equal([1, 2], reply.Rejected);
        Assert.Equal(System.ServiceProcess.ServiceControllerStatus.Running,
            new System.ServiceProcess.ServiceController("EventLog").Status);
    }

    /// <summary>
    /// The native admin changes, run as this user. Removing Revoke's blocks for an app
    /// that doesn't exist reads the firewall and deletes nothing, so it succeeds; stopping
    /// a service that doesn't exist fails, and says so. Nothing here changes the PC.
    /// </summary>
    [Fact]
    public void AdminChangesReportWhatFailed()
    {
        var watch = Stopwatch.StartNew();
        var failures = AdminChanges.Apply(
        [
            new ElevatedOp.RemoveBlocks(@"exe:c:\revoke-probe\does-not-exist.exe"),
            new ElevatedOp.StopService("RevokeNoSuchService"),
        ]);
        output.WriteLine($"{watch.ElapsedMilliseconds} ms: {string.Join(" | ", failures)}");
        Assert.Single(failures);
        Assert.StartsWith("Stop RevokeNoSuchService:", failures[0]);
    }

    /// <summary>
    /// Switches a real inbound allow rule off and on by its ID, as Revoke does for an app's
    /// "allow access" rules, then deletes it. Needs admin, so it only runs elevated.
    /// </summary>
    [Fact]
    public void SwitchesAnInboundRuleOffAndOnByItsId()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        Assert.SkipUnless(new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator),
            "Changing firewall rules needs admin.");
        var name = $"Revoke test {Guid.NewGuid():N}";
        void Netsh(string arguments)
        {
            using var netsh = Process.Start(new ProcessStartInfo("netsh.exe", arguments) { CreateNoWindow = true, UseShellExecute = false })!;
            netsh.WaitForExit();
            Assert.Equal(0, netsh.ExitCode);
        }
        FirewallRule Rule() => Firewall.Read()!.Single(r => r.Name == name);
        Netsh($"advfirewall firewall add rule name=\"{name}\" dir=in action=allow program=\"{Environment.SystemDirectory}\\PING.EXE\" enable=yes");
        try
        {
            var id = Rule().Id;
            Assert.True(Rule().Active);
            Assert.Empty(AdminChanges.Apply([new ElevatedOp.SetRuleEnabled(id, false)]));
            Assert.False(Rule().Active);
            Assert.Empty(AdminChanges.Apply([new ElevatedOp.SetRuleEnabled(id, true)]));
            Assert.True(Rule().Active);
        }
        finally
        {
            Netsh($"advfirewall firewall delete rule name=\"{name}\"");
        }
    }

    /// <summary>
    /// The Startup switch on a real scheduled task, end to end, for a stand-in app: a copy
    /// of ping.exe, started through conhost the way T3 Code's service task starts its
    /// server. The task has no trigger, so Windows never runs it, and it's deleted after.
    /// </summary>
    [Fact]
    public void SwitchesAScheduledTaskOffAndOn()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var previous = Settings.FilePath;
        var previousLog = Log.FilePath;
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        var name = $"Revoke test {Guid.NewGuid():N}";
        var path = $@"\{name}";
        int Schtasks(params string[] arguments)
        {
            var start = new ProcessStartInfo("schtasks.exe") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var argument in arguments) start.ArgumentList.Add(argument);
            using var schtasks = Process.Start(start)!;
            var said = schtasks.StandardOutput.ReadToEnd() + schtasks.StandardError.ReadToEnd();
            schtasks.WaitForExit();
            output.WriteLine($"schtasks {arguments[0]}: {said.Trim()}");
            return schtasks.ExitCode;
        }
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-standin.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var xml = Path.Combine(folder.FullName, "task.xml");
            File.WriteAllText(xml, $"""
                <?xml version="1.0" encoding="UTF-16"?>
                <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
                  <Principals>
                    <Principal id="Author">
                      <UserId>{identity.User!.Value}</UserId>
                      <LogonType>InteractiveToken</LogonType>
                      <RunLevel>LeastPrivilege</RunLevel>
                    </Principal>
                  </Principals>
                  <Actions Context="Author">
                    <Exec>
                      <Command>%SystemRoot%\System32\conhost.exe</Command>
                      <Arguments>--headless "{exe}" -n 1 127.0.0.1</Arguments>
                    </Exec>
                  </Actions>
                </Task>
                """, System.Text.Encoding.Unicode);
            Assert.Equal(0, Schtasks("/Create", "/XML", xml, "/TN", name, "/F"));

            var client = Client.FromPath(exe);
            bool? Enabled() => ScheduledTasks.Read().SingleOrDefault(t => t.Path == path)?.Enabled;
            Assert.True(Enabled());
            Assert.Contains(Startup.ReadScheduled(), e => e.Client == client && e.Item == new StartupItem.Scheduled(path) && e.Enabled);

            // Through the panel's switch, for a model that watches only the stand-in's row.
            var model = new Model(new Settings { Added = [client.Key] });
            var row = model.RowFor(client);
            Assert.NotNull(row);
            output.WriteLine(row.Cells[Pane.Startup].Help);
            Assert.True(row.IsOn(Pane.Startup));
            Assert.False(row.Cells[Pane.Startup].NeedsAdmin);

            var off = model.Revoke([client], [Pane.Startup], null, allowAdmin: false);
            output.WriteLine(off.Text);
            Assert.False(off.IsError, off.Text);
            Assert.False(Enabled());
            Assert.False(model.RowFor(client)!.IsOn(Pane.Startup));
            output.WriteLine(model.RowFor(client)!.Cells[Pane.Startup].Help);

            var on = model.Set(client, Pane.Startup, true);
            output.WriteLine(on.Text);
            Assert.False(on.IsError, on.Text);
            Assert.Equal("revoke-standin's scheduled task can start it again", on.Text);
            Assert.True(Enabled());
            Assert.True(model.RowFor(client)!.IsOn(Pane.Startup));

            // Switched off again, the app registers its task again, which replaces it
            // switched on, as an update of T3 Code's service does. Revoke switches it off
            // again at its next tick. Only the stand-in is watched, so that's all a tick does.
            var settings = model.Settings;
            settings.ServicesStartOnDemand = false;
            for (var i = 0; i < 5 && model.Snapshot.Watched.Any(r => r.Client != client); i++)
            {
                foreach (var other in model.Snapshot.Watched.Where(r => r.Client != client)) settings.Removed.Add(other.Client.Key);
                model.Refresh();
            }
            Assert.True(model.Snapshot.Watched.Select(r => r.Client).SequenceEqual([client]));
            Assert.False(model.Revoke([client], [Pane.Startup], null, allowAdmin: false).IsError);
            Assert.False(Enabled());
            Assert.Contains(client.Key, settings.KeepTasksOff);
            Assert.Equal(0, Schtasks("/Create", "/XML", xml, "/TN", name, "/F"));
            Assert.True(Enabled());
            model.Refresh(force: true);
            var retaken = model.Tick();
            output.WriteLine(retaken?.Text ?? "(nothing)");
            Assert.False(Enabled());
            Assert.Equal("revoke-standin registered its scheduled task again, so Revoke switched it off. Switch Startup on to allow it", retaken?.Text);
            // Until Startup is switched on in Revoke, which is how to allow it.
            Assert.False(model.Set(client, Pane.Startup, true).IsError);
            Assert.DoesNotContain(client.Key, settings.KeepTasksOff);
            model.Tick();
            Assert.True(Enabled());

            // A task that's gone says so, rather than failing some other way.
            Assert.Equal(0, Schtasks("/Delete", "/TN", name, "/F"));
            Assert.Throws<IOException>(() => ScheduledTasks.SetEnabled(path, false));
        }
        finally
        {
            if (ScheduledTasks.Read().Any(t => t.Path == path)) Schtasks("/Delete", "/TN", name, "/F");
            Settings.FilePath = previous;
            Log.FilePath = previousLog;
            for (var i = 0; i < 20; i++)
            {
                try { folder.Delete(recursive: true); break; }
                catch (UnauthorizedAccessException) { Thread.Sleep(100); }
                catch (IOException) { Thread.Sleep(100); }
            }
        }
    }

    /// <summary>
    /// Closing, end to end, for a stand-in app that quits to update itself: a window, a
    /// program shaped like its installer, and another program it leaves behind. The app is
    /// a copy of PowerShell showing a form off screen; the other two are copies of ping,
    /// one of them with an NSIS installer's name for itself added to the end of the file.
    /// Both are stopped: nothing an app started is left running when it closes, its
    /// installer included, since leaving one would leave a way to keep something running.
    /// The app has nothing but its processes, so it has no row once it quits.
    /// </summary>
    [Fact]
    public void ClosingStopsEverythingAnAppLeftRunningItsInstallerIncluded()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var previous = Settings.FilePath;
        var previousLog = Log.FilePath;
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        Process? app = null;
        var started = new List<Process>();
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-standin.exe");
            var setup = Path.Combine(folder.FullName, "RevokeStandinSetup-1.0.1.exe");
            var leftover = Path.Combine(folder.FullName, "revoke-leftover.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), exe);
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), setup);
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), leftover);
            File.AppendAllText(setup, "<assemblyIdentity name=\"Nullsoft.NSIS.exehead\" />");
            var script = Path.Combine(folder.FullName, "app.ps1");
            File.WriteAllText(script, $"""
                Add-Type -AssemblyName System.Windows.Forms
                Add-Type -AssemblyName System.Drawing
                Start-Process -FilePath '{setup}' -ArgumentList '-n','120','127.0.0.1' -WindowStyle Hidden
                Start-Process -FilePath '{leftover}' -ArgumentList '-n','120','127.0.0.1' -WindowStyle Hidden
                $form = New-Object System.Windows.Forms.Form
                $form.Text = 'Revoke test stand-in'
                $form.StartPosition = 'Manual'
                $form.Location = New-Object System.Drawing.Point(-30000, -30000)
                [void]$form.ShowDialog()
                """);
            var start = new ProcessStartInfo(exe) { CreateNoWindow = true, UseShellExecute = false };
            foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script }) start.ArgumentList.Add(argument);
            app = Process.Start(start)!;
            var client = Client.FromPath(exe);

            // Watch only the stand-in, as above.
            var settings = new Settings { Added = [client.Key], ServicesStartOnDemand = false };
            var model = new Model(settings);
            for (var i = 0; i < 5 && model.Snapshot.Watched.Any(r => r.Client != client); i++)
            {
                foreach (var row in model.Snapshot.Watched.Where(r => r.Client != client)) settings.Removed.Add(row.Client.Key);
                model.Refresh();
            }
            Process? Running(string path) =>
                Processes.List().FirstOrDefault(p => path.Equals(p.Path, StringComparison.OrdinalIgnoreCase)) is { } proc
                    ? Process.GetProcessById((int)proc.Pid) : null;
            Process? setupProcess = null, leftoverProcess = null;
            for (var i = 0; i < 150; i++)
            {
                model.Refresh();
                setupProcess ??= Running(setup);
                leftoverProcess ??= Running(leftover);
                if (model.RowFor(client) is { HasWindow: true } && setupProcess is not null && leftoverProcess is not null) break;
                Thread.Sleep(100);
            }
            if (setupProcess is not null) started.Add(setupProcess);
            if (leftoverProcess is not null) started.Add(leftoverProcess);
            Assert.True(model.RowFor(client) is { HasWindow: true }, "the stand-in never showed its window");
            Assert.NotNull(setupProcess);
            Assert.NotNull(leftoverProcess);
            Assert.True(model.Snapshot.Watched.Select(r => r.Client).SequenceEqual([client]));

            // One tick sees the window and what the app started; then the app quits.
            model.Tick();
            app.Kill();
            Assert.True(app.WaitForExit(5000));
            var activity = model.Tick();
            output.WriteLine(activity?.Text ?? "(nothing reported)");
            output.WriteLine(File.Exists(Log.FilePath) ? File.ReadAllText(Log.FilePath).Trim() : "(nothing logged)");

            Assert.True(leftoverProcess.WaitForExit(3000), "what the app left behind is still running");
            Assert.True(setupProcess.WaitForExit(3000), "the app's installer was left running");
        }
        finally
        {
            foreach (var process in started.Prepend(app).OfType<Process>())
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
                process.Dispose();
            }
            Settings.FilePath = previous;
            Log.FilePath = previousLog;
            for (var i = 0; i < 20; i++)
            {
                try { folder.Delete(recursive: true); break; }
                catch (UnauthorizedAccessException) { Thread.Sleep(100); }
                catch (IOException) { Thread.Sleep(100); }
            }
        }
    }

    /// <summary>
    /// Startup-folder shortcuts, read and switched the way Task Manager switches them. The
    /// shortcuts are in a folder of the test's own, so Windows never opens them; switching
    /// one writes a value under this user's StartupApproved key, removed afterwards.
    /// </summary>
    [Fact]
    public void SwitchesAStartupFolderShortcutOffAndOn()
    {
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var startup = Directory.CreateDirectory(Path.Combine(folder.FullName, "Startup")).FullName;
        var id = Guid.NewGuid().ToString("N");
        string direct = $"Revoke test {id}.lnk", throughCmd = $"Revoke test {id} cmd.lnk";
        const string approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
        try
        {
            var exe = Path.Combine(folder.FullName, "revoke-standin.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            Assert.SkipWhen(shellType is null, "The shell's shortcut object isn't available.");
            dynamic shell = Activator.CreateInstance(shellType!)!;
            void Shortcut(string name, string target, string arguments)
            {
                dynamic link = shell.CreateShortcut(Path.Combine(startup, name));
                link.TargetPath = target;
                link.Arguments = arguments;
                link.Save();
            }
            Shortcut(direct, exe, "-n 1 127.0.0.1");
            // Through a program that's part of Windows: the app is the one its arguments name.
            Shortcut(throughCmd, Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c \"{exe}\" -n 1 127.0.0.1");
            File.WriteAllText(Path.Combine(startup, "notes.txt"), "not a program");
            File.Copy(exe, Path.Combine(startup, "revoke-standin-direct.exe"));

            var client = Client.FromPath(exe);
            var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            List<StartupEntry> Read() => Startup.ReadShortcuts(startup, "", windowsDir);
            var entries = Read();
            foreach (var entry in entries) output.WriteLine($"{((StartupItem.Shortcut)entry.Item).Name} -> {entry.Client.Key} {(entry.Enabled ? "enabled" : "disabled")}");
            Assert.Equal(3, entries.Count);
            Assert.Contains(entries, e => e.Client == client && e.Item == new StartupItem.Shortcut(direct, false) && e.Enabled);
            Assert.Contains(entries, e => e.Client == client && e.Item == new StartupItem.Shortcut(throughCmd, false) && e.Enabled);
            Assert.Contains(entries, e => e.Client == Client.FromPath(Path.Combine(startup, "revoke-standin-direct.exe")) && e.Enabled);

            Startup.Set(new StartupItem.Shortcut(direct, false), false);
            Assert.False(Read().Single(e => e.Item == new StartupItem.Shortcut(direct, false)).Enabled);
            Assert.True(Read().Single(e => e.Item == new StartupItem.Shortcut(throughCmd, false)).Enabled);
            using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(approved))
                Assert.Equal(3, ((byte[])key!.GetValue(direct)!)[0]); // as Task Manager writes it
            Startup.Set(new StartupItem.Shortcut(direct, false), true);
            Assert.True(Read().Single(e => e.Item == new StartupItem.Shortcut(direct, false)).Enabled);

            // The one for every user needs admin rights, so it isn't switched from here.
            Assert.Throws<InvalidOperationException>(() => Startup.Set(new StartupItem.Shortcut(direct, true), false));
        }
        finally
        {
            using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(approved, writable: true))
            {
                key?.DeleteValue(direct, throwOnMissingValue: false);
                key?.DeleteValue(throwOnMissingValue: false, name: throughCmd);
            }
            folder.Delete(recursive: true);
        }
    }

    /// <summary>
    /// A CLI has no window to close, so stopping is its close: Revoke takes its links back
    /// then, and nothing else. The stand-in is a copy of ping in a folder shaped like the
    /// fx CLI's, with a link scheme of the test's own registered for it and removed after.
    /// </summary>
    [Fact]
    public void ACliThatStopsRunningLosesItsLinks()
    {
        var fx = Client.Cli("cli:fx");
        Assert.SkipWhen(new Model(new Settings()).RowFor(fx) is not null, "A real fx CLI is on this PC; the test leaves it alone.");
        var folder = Directory.CreateTempSubdirectory("revoke-test-");
        var previous = Settings.FilePath;
        var previousLog = Log.FilePath;
        var previousProgram = Links.Program;
        Settings.FilePath = Path.Combine(folder.FullName, "settings.json");
        Log.FilePath = Path.Combine(folder.FullName, "Revoke.log");
        // Only a Revoke.exe can stand in for an app's links; nothing opens this one.
        Links.Program = Path.Combine(folder.FullName, "Revoke.exe");
        var scheme = $"revoke-test-{Guid.NewGuid():N}";
        var classKey = $@"Software\Classes\{scheme}";
        Process? standIn = null;
        try
        {
            var exe = Path.Combine(Directory.CreateDirectory(Path.Combine(folder.FullName, ".fx")).FullName, "fx.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe);
            using (var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(classKey))
            {
                key.SetValue("URL Protocol", "");
                using var command = key.CreateSubKey(@"shell\open\command");
                command.SetValue(null, $"\"{exe}\" \"%1\"");
            }
            string Command()
            {
                using var command = Microsoft.Win32.Registry.CurrentUser.OpenSubKey($@"{classKey}\shell\open\command");
                return (string)command!.GetValue(null)!;
            }
            standIn = Process.Start(new ProcessStartInfo(exe, "-n 60 127.0.0.1") { CreateNoWindow = true })!;

            var settings = new Settings { ServicesStartOnDemand = false };
            var model = new Model(settings);
            for (var i = 0; i < 5 && model.Snapshot.Watched.Any(r => r.Client != fx); i++)
            {
                foreach (var row in model.Snapshot.Watched.Where(r => r.Client != fx)) settings.Removed.Add(row.Client.Key);
                model.Refresh();
            }
            Assert.True(model.Snapshot.Watched.Select(r => r.Client).SequenceEqual([fx]));
            var before = model.RowFor(fx)!;
            Assert.True(before.IsOn(Pane.Running));
            Assert.True(before.IsOn(Pane.Links));
            Assert.False(before.HasWindow);

            // Running, nothing happens, however many ticks pass.
            Assert.Null(model.Tick());
            Assert.Null(model.Tick());
            Assert.DoesNotContain(Links.Flag, Command());

            standIn.Kill();
            Assert.True(standIn.WaitForExit(5000));
            var activity = model.Tick();
            output.WriteLine(activity?.Text ?? "(nothing)");
            Assert.Equal("Revoked links for fx CLI when it stopped running", activity?.Text);
            Assert.Contains($" {Links.Flag} ", Command());
            Assert.Contains(fx.Key, settings.BlockLinks);
            Assert.False(model.RowFor(fx)!.IsOn(Pane.Links));
        }
        finally
        {
            if (standIn is { HasExited: false }) standIn.Kill();
            standIn?.Dispose();
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(classKey, throwOnMissingSubKey: false);
            Links.Program = previousProgram;
            Settings.FilePath = previous;
            Log.FilePath = previousLog;
            for (var i = 0; i < 20; i++)
            {
                try { folder.Delete(recursive: true); break; }
                catch (UnauthorizedAccessException) { Thread.Sleep(100); }
                catch (IOException) { Thread.Sleep(100); }
            }
        }
    }

    /// <summary>Reads everything and prints what the panel would show.</summary>
    [Fact]
    public void ReadsThisPc()
    {
        var watch = Stopwatch.StartNew();
        var model = new Model(new Settings());
        var first = watch.Elapsed;
        watch.Restart();
        model.Refresh();
        output.WriteLine($"first read {first.TotalMilliseconds:F0} ms, refresh {watch.Elapsed.TotalMilliseconds:F0} ms");
        watch.Restart();
        var scheduled = Startup.ReadScheduled();
        output.WriteLine($"scheduled tasks read in {watch.Elapsed.TotalMilliseconds:F0} ms");
        foreach (var entry in scheduled)
            output.WriteLine($"  task {((StartupItem.Scheduled)entry.Item).Name} -> {entry.Client.Key} {(entry.Enabled ? "enabled" : "disabled")}");
        watch.Restart();
        var shortcuts = Startup.ReadShortcuts();
        output.WriteLine($"Startup folder shortcuts read in {watch.Elapsed.TotalMilliseconds:F0} ms");
        foreach (var entry in shortcuts)
        {
            var shortcut = (StartupItem.Shortcut)entry.Item;
            output.WriteLine($"  shortcut {shortcut.Name}{(shortcut.Machine ? " (every user)" : "")} -> {entry.Client.Key} {(entry.Enabled ? "enabled" : "disabled")}");
        }
        output.WriteLine(model.Snapshot.Status);
        foreach (var row in model.Snapshot.AllRows)
        {
            var cells = string.Join(" ", Model.AllPanes.Select(p => row.Cells[p] switch
            {
                { Stale: true } => "stale",
                { Enabled: false, InUse: true } => "in-use",
                { Enabled: false } => "-",
                { On: true, InUse: true } => "IN-USE",
                { On: true } => "ON",
                _ => "off",
            }).Select(s => s.PadRight(7)));
            output.WriteLine($"{(row.Watched ? "W" : " ")} {row.Name,-22} {cells} procs={row.Processes} window={row.HasWindow} icon={row.Icon is not null} helpers=[{string.Join(", ", row.Helpers)}]");
        }
        Assert.NotEmpty(model.Snapshot.AllRows);
    }
}
