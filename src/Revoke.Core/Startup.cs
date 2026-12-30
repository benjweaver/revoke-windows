using System.Runtime.InteropServices;
using Microsoft.CSharp.RuntimeBinder;
using Microsoft.Win32;

namespace Revoke.Core;

/// <summary>A packaged app's startup task, a Run key value, a shortcut in a Startup
/// folder, or a Task Scheduler task. Machine-wide Run values and the shared Startup
/// folder are for every user, and switching them needs admin rights.</summary>
public abstract record StartupItem
{
    public sealed record Task(string Family, string TaskId) : StartupItem;
    public sealed record Run(string Name, bool Machine, bool Wow64) : StartupItem;
    /// <param name="Name">The file's name in the Startup folder: "Agent.lnk".</param>
    public sealed record Shortcut(string Name, bool Machine) : StartupItem;
    /// <param name="Path">The task's path in Task Scheduler: "\t3code-PC-Name".</param>
    public sealed record Scheduled(string Path) : StartupItem
    {
        /// <summary>The task as Task Scheduler's list names it.</summary>
        public string Name => Path.TrimStart('\\');
    }
}

public sealed record StartupEntry(Client Client, StartupItem Item, bool Enabled);

/// <summary>What starts when you sign in, switched the way Settings › Apps › Startup does.</summary>
public static class Startup
{
    const string Tasks = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
    const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Run32Key = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    const string Approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    const string ApprovedFolder = Approved + @"\StartupFolder";

    public static List<StartupEntry> Read(IEnumerable<Package> packages)
    {
        var entries = new List<StartupEntry>();
        foreach (var package in packages)
        {
            foreach (var (taskId, byDefault) in package.StartupTasks)
            {
                using var key = Registry.CurrentUser.OpenSubKey($@"{Tasks}\{package.Family}\{taskId}");
                // 0 disabled, 1 disabled by the user, 2 enabled, 3 disabled by policy,
                // 4 enabled by policy. A task never switched has no state yet.
                var enabled = key?.GetValue("State") is int state ? state is 2 or 4 : byDefault;
                entries.Add(new StartupEntry(Client.Package(package.Family), new StartupItem.Task(package.Family, taskId), enabled));
            }
        }
        foreach (var (root, machine, path, wow64) in new[]
        {
            (Registry.CurrentUser, false, RunKey, false),
            (Registry.LocalMachine, true, RunKey, false),
            (Registry.LocalMachine, true, Run32Key, true),
        })
        {
            using var key = root.OpenSubKey(path);
            if (key is null) continue;
            using var approved = root.OpenSubKey($@"{Approved}\{(wow64 ? "Run32" : "Run")}");
            foreach (var name in key.GetValueNames())
            {
                if (key.GetValue(name) is not string command) continue;
                // The first byte is even while enabled and odd once switched off.
                var enabled = approved?.GetValue(name) is not byte[] { Length: > 0 } bytes || bytes[0] % 2 == 0;
                entries.Add(new StartupEntry(Client.FromPath(Client.ProgramInCommand(command)), new StartupItem.Run(name, machine, wow64), enabled));
            }
        }
        return entries;
    }

    /// <summary>The apps this user's scheduled tasks start, which Task Manager's Startup
    /// apps list leaves out. Slower to read than the registry, so the model reads these
    /// once a minute rather than on every refresh.</summary>
    public static List<StartupEntry> ReadScheduled()
    {
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var entries = new List<StartupEntry>();
        foreach (var task in ScheduledTasks.Read())
        {
            if (ScheduledTasks.ClientOf(task.Program, task.Arguments, windowsDir) is { } client)
                entries.Add(new StartupEntry(client, new StartupItem.Scheduled(task.Path), task.Enabled));
        }
        return entries;
    }

    /// <summary>
    /// What the Startup folders open at sign-in: this user's (shell:startup) and the one for
    /// every user. A shortcut counts for the program it points at, or the app that program
    /// runs when it's one of Windows' own, as for a scheduled task; a program put there
    /// directly counts for itself. Switched off the way Task Manager does, which leaves the
    /// file where it is. Resolving shortcuts takes the shell, so the model reads these once
    /// a minute, with the scheduled tasks.
    /// </summary>
    public static List<StartupEntry> ReadShortcuts() => ReadShortcuts(
        Environment.GetFolderPath(Environment.SpecialFolder.Startup),
        Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
        Environment.GetFolderPath(Environment.SpecialFolder.Windows));

    internal static List<StartupEntry> ReadShortcuts(string userFolder, string machineFolder, string windowsDir)
    {
        var entries = new List<StartupEntry>();
        object? shell = null;
        try
        {
            foreach (var (folder, machine) in new[] { (userFolder, false), (machineFolder, true) })
            {
                if (folder.Length == 0 || !Directory.Exists(folder)) continue;
                using var approved = (machine ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(ApprovedFolder);
                foreach (var file in Directory.EnumerateFiles(folder))
                {
                    string? program;
                    var arguments = "";
                    switch (Path.GetExtension(file).ToLowerInvariant())
                    {
                        case ".lnk":
                            shell ??= Type.GetTypeFromProgID("WScript.Shell") is { } type ? Activator.CreateInstance(type) : null;
                            if (shell is null) continue;
                            (program, arguments) = Target(shell, file);
                            break;
                        case ".exe":
                            program = file;
                            break;
                        default:
                            continue;
                    }
                    if (program is null || ScheduledTasks.ClientOf(program, arguments, windowsDir) is not { } client) continue;
                    var name = Path.GetFileName(file);
                    // The first byte is even while enabled and odd once switched off.
                    var enabled = approved?.GetValue(name) is not byte[] { Length: > 0 } bytes || bytes[0] % 2 == 0;
                    entries.Add(new StartupEntry(client, new StartupItem.Shortcut(name, machine), enabled));
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        finally
        {
            if (shell is not null) Marshal.FinalReleaseComObject(shell);
        }
        return entries;
    }

    /// <summary>The program a shortcut opens and what it passes it, as the shell reads the file.</summary>
    static (string? Program, string Arguments) Target(object shell, string file)
    {
        try
        {
            dynamic link = ((dynamic)shell).CreateShortcut(file);
            var target = link.TargetPath as string;
            var arguments = link.Arguments as string;
            return string.IsNullOrWhiteSpace(target) ? (null, "")
                : (Environment.ExpandEnvironmentVariables(target), Environment.ExpandEnvironmentVariables(arguments ?? ""));
        }
        catch (Exception e) when (e is COMException or RuntimeBinderException or InvalidCastException or IOException or UnauthorizedAccessException)
        {
            return (null, "");
        }
    }

    /// <summary>Switches an item on or off without admin rights. Machine-wide ones go
    /// through <see cref="Elevated"/> instead.</summary>
    public static void Set(StartupItem item, bool enabled)
    {
        switch (item)
        {
            case StartupItem.Task task:
                using (var key = Registry.CurrentUser.CreateSubKey($@"{Tasks}\{task.Family}\{task.TaskId}"))
                    key.SetValue("State", enabled ? 2 : 1, RegistryValueKind.DWord);
                break;
            case StartupItem.Run { Machine: false } run:
                using (var key = Registry.CurrentUser.CreateSubKey($@"{Approved}\Run"))
                    key.SetValue(run.Name, Approval(enabled), RegistryValueKind.Binary);
                break;
            case StartupItem.Shortcut { Machine: false } shortcut:
                using (var key = Registry.CurrentUser.CreateSubKey(ApprovedFolder))
                    key.SetValue(shortcut.Name, Approval(enabled), RegistryValueKind.Binary);
                break;
            case StartupItem.Scheduled scheduled:
                ScheduledTasks.SetEnabled(scheduled.Path, enabled);
                break;
            default:
                throw new InvalidOperationException("Needs admin rights.");
        }
    }

    /// <summary>StartupApproved's 12-byte format: a state byte, three zero bytes, and the
    /// FILETIME it was switched off (zero while on).</summary>
    public static byte[] Approval(bool enabled)
    {
        var bytes = new byte[12];
        bytes[0] = (byte)(enabled ? 2 : 3);
        if (!enabled) BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()).CopyTo(bytes, 4);
        return bytes;
    }

    /// <summary>Where Windows keeps whether each machine-wide Run value is switched on, or
    /// each shortcut in the Startup folder for every user.</summary>
    public static string ApprovedKey(bool wow64, bool folder = false) =>
        folder ? ApprovedFolder : $@"{Approved}\{(wow64 ? "Run32" : "Run")}";
}
