---
name: verify
description: Build Revoke for Windows with warnings as errors, run its tests, and check behavior on a Windows machine or VM. Use before committing a code change, and when asked to verify a change to this project.
---

# Verify Revoke for Windows

Verified means the app and helper publish with no warnings (they are errors), the tests
pass, and the changed behavior was seen working on Windows, as a standard user.

Needs Windows 10 2004 or later and the .NET 10 SDK named in `global.json`. On macOS or
Linux this project cannot be built or tested: say so and report it as unverified.

## Commands, in order

Run them in an ordinary terminal, not one inside a packaged (MSIX) app such as an AI
agent's desktop app, whose registry writes stay in that app's container.

```powershell
dotnet restore src/Revoke.Helper            # the app's build publishes the helper but doesn't restore it
dotnet build src/Revoke                     # app, core, and helper compile without warnings
dotnet test --project tests/Revoke.Core.Tests
dotnet publish src/Revoke -c Release -o publish   # must produce publish\Helper\RevokeHelper.exe
```

The tests read this PC. They also stop processes they start themselves, and add then remove
made-up link schemes in the user's part of the registry.

## Behavior checks

Firewall, service, privacy, link, and panel changes need more than tests. Use a test
machine or VM, because Revoke stops apps and blocks their network, including an agent that
is doing the checking.

- With an Aviary-managed Windows VM running, signed in, and configured for Aviary SSH:
  `powershell -ExecutionPolicy Bypass -File scripts\vm-test.ps1` (add `-Machine <ID>` if
  several run). An out-of-date helper shows a UAC prompt that a person must approve. Ask
  before starting a VM. Reports go under `publish\vm-test\results\`.
- By hand: `powershell -ExecutionPolicy Bypass -File scripts\install.ps1` replaces the
  installed Revoke with this build. Then use the changed switch and check
  `%LOCALAPPDATA%\Revoke\Revoke.log` and, for network changes,
  `Get-NetFirewallRule -Group Revoke` and whether the connection is really blocked.

## What this cannot check

- Installed apps a test machine doesn't have; the VM suite reports them as skipped.
- Authenticated model calls under an Internet limit, which need a signed-in person.
- ARM64 native behavior, unless run on ARM64.
- The release scripts and download install, which act on a published GitHub release.

## Report

Say which commands ran and passed, the test count, the Windows version, whether the account
was a standard user, what you saw in the app, and what was not run or was skipped.
