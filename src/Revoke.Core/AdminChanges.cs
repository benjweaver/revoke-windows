using System.ComponentModel;
using System.Management;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using Microsoft.Win32;

namespace Revoke.Core;

/// <summary>
/// Makes admin changes through Windows' own interfaces: the Service Control Manager,
/// the firewall's management provider (to switch rules on and off and delete them by
/// their exact ID), the Windows Firewall COM API (to create rules), and the registry.
/// Runs as SYSTEM in the helper service, or as admin in the helper program after a UAC
/// prompt.
/// </summary>
public static partial class AdminChanges
{
    const string FirewallNamespace = @"\\.\root\StandardCimv2";

    /// <summary>Makes every change, carrying on past failures. Returns the failures.</summary>
    public static List<string> Apply(IEnumerable<ElevatedOp> ops)
    {
        var failures = new List<string>();
        foreach (var op in ops)
        {
            try
            {
                Apply(op);
            }
            catch (Exception e) when (e is ManagementException or COMException or Win32Exception or InvalidOperationException
                or UnauthorizedAccessException or IOException or System.ServiceProcess.TimeoutException or ArgumentException)
            {
                failures.Add($"{Elevated.Describe(op)}: {e.Message.Trim()}");
            }
        }
        return failures;
    }

    static void Apply(ElevatedOp op)
    {
        switch (op)
        {
            case ElevatedOp.StopService s:
                using (var service = new ServiceController(s.Name))
                {
                    if (service.Status is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending) break;
                    service.Stop(stopDependentServices: true);
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
                break;

            case ElevatedOp.SetServiceStart s:
                SetStartType(s.Name, s.Start);
                break;

            case ElevatedOp.SetRuleEnabled r:
                SetRuleEnabled(r.Id, r.Enabled);
                break;

            case ElevatedOp.BlockLocalNetwork b:
                AddBlocks(b);
                break;

            case ElevatedOp.RemoveBlocks r:
                RemoveBlocks(Firewall.DescriptionPrefix + r.ClientKey);
                break;

            case ElevatedOp.BlockInternet b:
                AddInternetBlocks(b);
                break;

            case ElevatedOp.RemoveInternetBlocks r:
                RemoveInternetBlocks(r);
                break;

            case ElevatedOp.SetMachineStartup m:
                using (var key = Registry.LocalMachine.CreateSubKey(Startup.ApprovedKey(m.Wow64, m.Folder)))
                    key.SetValue(m.Name, Startup.Approval(m.Enabled), RegistryValueKind.Binary);
                break;

            default:
                throw new ArgumentException("Not a change Revoke makes.");
        }
    }

    /// <summary>Escapes a value for a WMI object path.</summary>
    /// <summary>One outbound block rule per protocol, through the Windows Firewall COM API.</summary>
    static void AddBlocks(ElevatedOp.BlockLocalNetwork block)
    {
        if (!Firewall.IsExecutable(block.Program)) return;
        var program = Firewall.LongProgramPath(block.Program);
        var ownRules = (Firewall.Read() ?? throw new InvalidOperationException("Couldn't read firewall rules."))
            .Where(r => r.Group == Firewall.Group && r.Description == Firewall.DescriptionPrefix + block.ClientKey);
        var missing = Firewall.MissingBlockProtocols(program, ownRules);
        if (missing.Length == 0) return;
        var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        dynamic policy = Activator.CreateInstance(policyType)!;
        foreach (var protocol in missing) // TCP, UDP
        {
            dynamic rule = Activator.CreateInstance(ruleType)!;
            rule.Name = $"Revoke: keep {block.Label} off the local network";
            rule.Description = Firewall.DescriptionPrefix + block.ClientKey;
            rule.Grouping = Firewall.Group;
            rule.ApplicationName = program;
            rule.Protocol = protocol; // before ports, which only apply to TCP and UDP
            rule.RemotePorts = Firewall.Ports;
            rule.RemoteAddresses = string.Join(',', Firewall.LocalAddresses);
            rule.Direction = 2; // NET_FW_RULE_DIR_OUT
            rule.Action = 0; // NET_FW_ACTION_BLOCK
            rule.Profiles = 0x7FFFFFFF; // NET_FW_PROFILE2_ALL
            rule.Enabled = true;
            policy.Rules.Add(rule);
        }
    }

    /// <summary>One outbound internet-host allowlist rule per protocol, through the Windows Firewall COM API.</summary>
    static void AddInternetBlocks(ElevatedOp.BlockInternet block)
    {
        if (!Firewall.IsExecutable(block.Program)) return;
        var program = Firewall.LongProgramPath(block.Program);
        var ownRules = (Firewall.Read() ?? throw new InvalidOperationException("Couldn't read firewall rules."))
            .Where(r => r.Group == Firewall.Group && r.Description == Firewall.InternetDescriptionPrefix + block.ClientKey);
        var missing = Firewall.MissingBlockProtocols(program, ownRules);
        if (missing.Length == 0) return;
        var ips = InternetHosts.ResolveAllowedIps(block.Hosts);
        var ranges = InternetHosts.ComplementRanges(ips);
        if (ranges.Count == 0) return;
        var remoteAddresses = string.Join(',', ranges);
        var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        var ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        dynamic policy = Activator.CreateInstance(policyType)!;
        foreach (var protocol in missing) // TCP, UDP
        {
            dynamic rule = Activator.CreateInstance(ruleType)!;
            rule.Name = $"Revoke: keep {block.Label} to its model's hosts on the internet";
            rule.Description = Firewall.InternetDescriptionPrefix + block.ClientKey;
            rule.Grouping = Firewall.Group;
            rule.ApplicationName = program;
            rule.Protocol = protocol; // before ports, which only apply to TCP and UDP
            rule.RemotePorts = Firewall.Ports;
            rule.RemoteAddresses = remoteAddresses;
            rule.Direction = 2; // NET_FW_RULE_DIR_OUT
            rule.Action = 0; // NET_FW_ACTION_BLOCK
            rule.Profiles = 0x7FFFFFFF; // NET_FW_PROFILE2_ALL
            rule.Enabled = true;
            policy.Rules.Add(rule);
        }
    }

    static void RemoveInternetBlocks(ElevatedOp.RemoveInternetBlocks r) =>
        RemoveBlocks(Firewall.InternetDescriptionPrefix + r.ClientKey);

    /// <summary>Deletes every firewall rule Revoke added, as when removing the helper.
    /// Returns why it couldn't, or null.</summary>
    public static string? RemoveAllRules()
    {
        try
        {
            RemoveBlocks(null);
            return null;
        }
        catch (Exception e) when (e is ManagementException or COMException or UnauthorizedAccessException)
        {
            return $"Remove Revoke's firewall rules: {e.Message.Trim()}";
        }
    }

    /// <summary>
    /// Switches one rule on or off by its exact ID. The firewall provider's rules aren't keyed
    /// by ID (their keys are the policy's names), so a path naming the ID is invalid: the rule
    /// is looked up instead. Enable and Disable return nothing, and the two-argument
    /// InvokeMethod throws looking for a return value, so this uses the one that doesn't.
    /// </summary>
    static void SetRuleEnabled(string id, bool enabled)
    {
        using var searcher = new ManagementObjectSearcher(new ManagementScope(FirewallNamespace),
            new ObjectQuery($"SELECT * FROM MSFT_NetFirewallRule WHERE InstanceID = '{EscapeWql(id)}'"));
        var found = false;
        foreach (ManagementObject rule in searcher.Get())
        {
            using (rule)
            {
                found = true;
                rule.InvokeMethod(enabled ? "Enable" : "Disable", null, null)?.Dispose();
            }
        }
        // Windows can remove an app's inbound rules during an update. Restoring a
        // deleted rule is already complete; don't recreate it or leave saved IDs
        // stuck forever. A missing rule while revoking still signals a failure.
        if (!found && !enabled) throw new InvalidOperationException("the rule is gone");
    }

    /// <summary>A value for a single-quoted WQL string.</summary>
    internal static string EscapeWql(string value) => value.Replace("\\", "\\\\").Replace("'", "\\'");

    /// <summary>Deletes Revoke's rules with this description, or all of them, each by its own ID.</summary>
    static void RemoveBlocks(string? description)
    {
        using var searcher = new ManagementObjectSearcher(new ManagementScope(FirewallNamespace),
            new ObjectQuery($"SELECT * FROM MSFT_NetFirewallRule WHERE RuleGroup = '{Firewall.Group}'"));
        foreach (ManagementObject rule in searcher.Get())
        {
            using (rule)
            {
                if (description is null || rule["Description"] as string == description) rule.Delete();
            }
        }
    }

    /// <summary>
    /// Sets how a service starts. A packaged app's service (Claude's, ChatGPT's) refuses the
    /// service API to everyone but Windows' package installer, so for those the start value
    /// goes straight into the service's registry key, which administrators may write; the
    /// service manager reads it at the next restart.
    /// </summary>
    static void SetStartType(string name, int start)
    {
        try
        {
            SetStartTypeThroughServiceManager(name, start);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 5) // ERROR_ACCESS_DENIED
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}", writable: true)
                ?? throw new InvalidOperationException($"{name} isn't installed.");
            if (key.GetValue("Type") is not int type || (type & 0x200) == 0) throw; // only packaged services
            key.SetValue("Start", start, RegistryValueKind.DWord);
        }
    }

    static void SetStartTypeThroughServiceManager(string name, int start)
    {
        var manager = OpenSCManagerW(null, null, 0x1); // SC_MANAGER_CONNECT
        if (manager == 0) throw new Win32Exception();
        try
        {
            var service = OpenServiceW(manager, name, 0x2); // SERVICE_CHANGE_CONFIG
            if (service == 0) throw new Win32Exception();
            try
            {
                const uint NoChange = 0xFFFFFFFF;
                if (!ChangeServiceConfigW(service, NoChange, (uint)start, NoChange, null, null, 0, null, null, null, null))
                    throw new Win32Exception();
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(manager);
        }
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    internal static partial nint OpenSCManagerW(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    internal static partial nint OpenServiceW(nint manager, string name, uint access);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ChangeServiceConfigW(nint service, uint type, uint start, uint errorControl, string? binaryPath,
        string? loadOrderGroup, nint tagId, string? dependencies, string? account, string? password, string? displayName);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseServiceHandle(nint handle);
}
