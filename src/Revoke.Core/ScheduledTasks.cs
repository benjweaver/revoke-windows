using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Xml;
using System.Xml.Linq;
using Microsoft.CSharp.RuntimeBinder;

namespace Revoke.Core;

/// <param name="Path">The task's path in Task Scheduler: "\t3code-PC-Name".</param>
/// <param name="Program">What it runs, with environment variables expanded.</param>
/// <param name="Arguments">The rest of its command line.</param>
public sealed record ScheduledTask(string Path, string Program, string Arguments, bool Enabled);

/// <summary>
/// Task Scheduler tasks, which start a program at sign-in or on a timer, with no window,
/// and which Task Manager's Startup apps list leaves out. T3 Code's background service is
/// one: "t3 service install" registers a task that starts its server at sign-in and tries
/// again every minute, so stopping the server alone doesn't keep it stopped.
/// Only tasks that run as the signed-in user without elevation are read. Those are the
/// ones this user can switch off without admin rights.
/// </summary>
public static class ScheduledTasks
{
    const int IncludeHidden = 1; // TASK_ENUM_HIDDEN

    /// <summary>This user's own tasks, outside the folder Windows keeps its own in.</summary>
    public static List<ScheduledTask> Read()
    {
        var tasks = new List<ScheduledTask>();
        object? service = null;
        try
        {
            service = Connect();
            if (service is null) return tasks;
            dynamic scheduler = service;
            using var identity = WindowsIdentity.GetCurrent();
            Collect(scheduler.GetFolder(@"\"), identity.Name, identity.User?.Value, tasks);
        }
        catch (Exception e) when (IsSchedulerFailure(e) || e is UnauthorizedAccessException) { }
        finally
        {
            if (service is not null) Marshal.FinalReleaseComObject(service);
        }
        return tasks;
    }

    static void Collect(dynamic folder, string? userName, string? userSid, List<ScheduledTask> tasks)
    {
        foreach (dynamic task in folder.GetTasks(IncludeHidden))
        {
            try
            {
                if (Parse((string)task.Path, (string)task.Xml, (bool)task.Enabled, userName, userSid) is { } read) tasks.Add(read);
            }
            catch (Exception e) when (IsSchedulerFailure(e) || e is UnauthorizedAccessException) { }
        }
        foreach (dynamic child in folder.GetFolders(0))
        {
            // Hundreds of tasks that are part of Windows, none of them an app's.
            if (((string)child.Path).Equals(@"\Microsoft", StringComparison.OrdinalIgnoreCase)) continue;
            Collect(child, userName, userSid, tasks);
        }
    }

    /// <summary>A task from its definition, if it runs a program as this user without
    /// elevation. Null for one that runs as someone else or elevated, which this user can't
    /// switch, or that has nothing to run.</summary>
    internal static ScheduledTask? Parse(string path, string xml, bool enabled, string? userName, string? userSid)
    {
        XElement? task;
        try { task = XDocument.Parse(xml).Root; }
        catch (XmlException) { return null; }
        if (task is null) return null;
        var ns = task.Name.Namespace;
        var principal = task.Element(ns + "Principals")?.Element(ns + "Principal");
        var runsAs = principal?.Element(ns + "UserId")?.Value.Trim();
        if (string.IsNullOrEmpty(runsAs) || !IsUser(runsAs, userName, userSid)) return null;
        if (principal!.Element(ns + "RunLevel")?.Value.Trim() == "HighestAvailable") return null;
        var exec = task.Element(ns + "Actions")?.Element(ns + "Exec");
        var command = exec?.Element(ns + "Command")?.Value.Trim().Trim('"');
        if (string.IsNullOrEmpty(command)) return null;
        // Task Scheduler expands environment variables in both.
        return new ScheduledTask(path, Environment.ExpandEnvironmentVariables(command),
            Environment.ExpandEnvironmentVariables(exec!.Element(ns + "Arguments")?.Value ?? ""), enabled);
    }

    /// <summary>Task Scheduler names a user by SID, "PC\Name", or the name alone.</summary>
    static bool IsUser(string runsAs, string? userName, string? userSid)
    {
        if (runsAs.Equals(userSid, StringComparison.OrdinalIgnoreCase)) return true;
        if (userName is null) return false;
        return runsAs.Equals(userName, StringComparison.OrdinalIgnoreCase)
            || runsAs.Equals(userName[(userName.LastIndexOf('\\') + 1)..], StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The app a task starts. A task often runs its program through a host that's part of
    /// Windows (T3 Code's runs conhost.exe --headless "…\t3.exe"), so when the program
    /// itself is Windows', the app is the first program its arguments name. Null when
    /// neither names one.
    /// </summary>
    internal static Client? ClientOf(string program, string arguments, string windowsDir)
    {
        // A task can name its program with either slash; a client's path has backslashes.
        program = program.Replace('/', '\\');
        var argv = AgentCli.ParseCommandLine($"\"{program}\" {arguments}");
        if (AgentCli.CanonicalId(program, arguments: argv) is { } cli) return Client.Cli(cli);
        bool InWindows(string path) => path.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase);
        if (!InWindows(program)) return Path.IsPathFullyQualified(program) ? Client.FromPath(program) : null;
        foreach (var argument in argv.Skip(1).Select(a => a.Replace('/', '\\')))
        {
            if (!Path.IsPathFullyQualified(argument)) continue;
            if (AgentCli.CanonicalId(argument) is { } named) return Client.Cli(named);
            if (Firewall.IsExecutable(argument) && !InWindows(argument)) return Client.FromPath(argument);
        }
        return null;
    }

    /// <summary>Switches a task on or off, as Task Scheduler's Enable and Disable do. A
    /// task that's running keeps running; disabling only stops Windows starting it.</summary>
    public static void SetEnabled(string path, bool enabled)
    {
        object? service = null;
        try
        {
            service = Connect() ?? throw new IOException("Task Scheduler isn't available.");
            dynamic scheduler = service;
            dynamic task = scheduler.GetFolder(@"\").GetTask(path);
            task.Enabled = enabled;
        }
        catch (Exception e) when (IsSchedulerFailure(e))
        {
            throw new IOException($"Couldn't switch the scheduled task {path.TrimStart('\\')} {(enabled ? "on" : "off")}: {e.Message}", e);
        }
        finally
        {
            if (service is not null) Marshal.FinalReleaseComObject(service);
        }
    }

    /// <summary>Task Scheduler's scripting object, connected to this PC as this user.</summary>
    static object? Connect()
    {
        if (Type.GetTypeFromProgID("Schedule.Service") is not { } type) return null;
        var service = Activator.CreateInstance(type);
        if (service is null) return null;
        dynamic scheduler = service;
        scheduler.Connect();
        return service;
    }

    static bool IsSchedulerFailure(Exception e) =>
        e is COMException or RuntimeBinderException or InvalidCastException or FileNotFoundException or DirectoryNotFoundException;
}
