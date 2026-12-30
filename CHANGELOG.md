# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Each release's notes on GitHub come
from its section below.

## [Unreleased]

## [0.8.0] - 2026-12-29

### Added

- The Startup switch covers scheduled tasks that start a watched app in the background,
  which Task Manager's Startup apps list leaves out. T3 Code's background service
  (`t3 service install`) is one: its task starts the server when you sign in and tries
  again every minute, so the server came back within a minute of being stopped.
  Switching Startup off disables the task, and Running's help says when a task can start
  the app again. Only tasks that run as you without elevation are listed. When an app
  registers its task again, which switches it back on, Revoke switches it off again
  within a minute while Startup is off for the app.
- The Startup switch covers shortcuts in the Startup folders, yours and the one for
  every user (which needs admin rights), switched the way Task Manager switches them.
- A coding-agent CLI has no window to close, so stopping is its close: with "when an
  app's last window closes" on, Revoke takes a CLI's links back once it stops running.
  Its other switches stay as they are.

### Changed

- The copies of other agents that T3 Code keeps under `%USERPROFILE%\.t3\tools\` (its
  managed Codex, and agents it installs from the ACP registry: Claude, Codex, Cursor,
  Grok Build, GitHub Copilot, Kiro, OpenCode, Pi, Muse Code, Devin, Gemini, and Factory
  Droid) show in their own CLI's row, with that CLI's allowed hosts, instead of T3
  Code's. T3 Code's own firewall rules no longer name them.
- Revoking Startup and Running together switches Startup off first, so a scheduled task
  can't start the app again in between.
- A program inside a watched app's own folder shows in the app's row and stops with it,
  whatever started it. Grok Build's agent host, which the app starts detached on the
  `node.exe` it ships, used to show as the Grok CLI and keep running after the window
  closed.
- A program from a packaged app's folder that a CLI runs without the app (the Codex CLI
  uses the `node_repl.exe` ChatGPT ships) counts for the CLI. ChatGPT no longer shows as
  running while it's closed.

### Fixed

- GitHub Copilot CLI's native program, which npm installs in a package of its own
  (`@github\copilot-win32-x64`), is recognized as the Copilot CLI.
- A watched app with nothing but its processes (no links, startup entry, or service)
  has no row once it quits, and what it left running was never stopped. It is now.
- Local network and Internet blocks for a packaged app no longer cover programs that
  are part of Windows, such as `RuntimeBroker.exe` and `dllhost.exe`, which run with the
  app's identity. A firewall rule names a program by its path, so those rules also
  covered every other app's. Rules made before go when the switch is next turned on.

## [0.7.0] - 2026-12-28

### Added

- Set separate Local network and Internet timers, automatic stop rules (time limit with
  an explicit **Off** choice, last-window-close, quit, and lock/sleep), and Internet
  limiting on automatic stops for each app in **Permission profile** (from the row
  right-click menu or **Settings › Watched apps**). Timed requests use the shortest
  applicable duration, and the profile dialog scrolls cleanly on small displays.
- Start a Local network or Internet timer from **Allow temporarily** in the panel header
  or a row's right-click menu without waiting for an app to ask. **Change time** in the
  **On for now** strip shortens or extends a running timer without re-blocking.
- Choose **Keep on** in a verified network access request prompt or beside a running
  timer to remove the timer without interrupting access. Unverified/claimed requests
  never offer **Keep on**.
- Right-click a packaged app and choose **Review in Settings** to open Screen capture,
  Camera, Microphone, or Location in Windows Settings without revoking first.
- T3 Code (and T3 Code Dev, including `t3code://` and `t3code-dev://` links and managed
  tools under `%USERPROFILE%\.t3\tools\`), OpenCode Desktop, Cursor, and Zed are watched
  by default.
- Standalone coding-agent CLI support (`cli:` keys) for `t3`, `claude`, `codex`, `agy`,
  `cursor-agent`, `grok`, `copilot`, `kiro-cli`, `opencode`, `pi`, `muse`, `fx`,
  `devin`, `gemini`, and `droid`, including Running / End task, time limits, profiles,
  timers, access-request tracing, and firewall rules for dedicated executables (shared
  runtimes like `node.exe` and `cmd.exe` are never added to firewall rules).

### Changed

- Access request prompts name every affected client in the chain, label profile-shortened
  timers, use **Allow for …** for traced network requests and **Open Settings** for
  privacy requests, and wait for the firewall change to succeed before replying `yes`.
- Switching Local network or Internet on from the **All watched apps** row applies only
  to currently restricted apps and honors each app's profile timer.
- Apps with custom profiles, active rules, or active timers remain visible in the panel
  and editable in Settings after quitting.

## [0.6.1] - 2026-12-23

### Fixed

- The prompt before a link or file opens an app could cut off the end of the link, with
  nothing to say there was more, and Ctrl+End didn't bring up the rest of a long one. An
  app's reason for asking for access was cut off the same way. The prompt now makes room
  for the text, and only text too long for its box has to be scrolled.

## [0.6.0] - 2026-12-23

### Added

- Access you gave for a while, by saying yes when an app asked, no longer looks like a
  switch left on. Its switch shows a clock and the time left, and a strip at the top of
  the panel lists everything that's on for now, with when it ends and an **End now**
  button.
- **Limit the internet on automatic stops too**, in Settings, has the automatic options
  also switch Internet off, keeping each app to its provider's hosts. Off by default, and
  it needs the admin helper. Revoke all watched still always limits the internet.
- **Tray lock opens**, in Settings: while a watched app is running or can capture the
  screen, as before, or only while one is running.
- The panel's columns are grouped by how they behave: privacy access, which only Windows
  Settings can switch on, and what Revoke switches both ways. A key under the switches
  says what the shapes showing now mean.
- The row for all watched apps says how many it covers. A switch that's on for only some
  of them has its knob in the middle and says for how many.
- DeepSeek's apps, Antigravity IDE, Trae CN, and CodeBuddy are watched by default, as in
  Revoke for macOS.

### Changed

- All Access is a **Revoke** button in each row, since it could only ever switch off.
- Automatic stops also end local network and internet access given for a while.
- The panel narrows on a small screen, and scrolls on one too small for it. App names
  too long for their column end in an ellipsis.
- The sentence about Windows Settings under the panel is gone: the column groups say it.

### Fixed

- Access given for a while stayed on for good if Revoke quit before its time was up.
  Revoke now saves when it ends, and takes it back the next time it runs.
- Opening the panel crashed Revoke on a screen narrower than the panel, such as a small
  one at 200% scaling.
- If switching Network or Internet off failed, Revoke forgot that the access was only
  for a while. It now keeps the deadline until the block is back.
- The status said a watched app was running when it had quit but could still capture the
  screen. It now says which it is.
- Screen readers hear each app's switches as a group named for the app, hear when access
  ends and how many apps a switch is on for, skip the icons, and are told what Revoke
  just did. The box in Revoke's questions has a name.
- Error text in the panel is darker in light mode, at least 4.5:1 against the panel.

## [0.5.0] - 2026-11-18

### Added

- An Internet switch limits a watched app's outbound TCP and UDP connections to its
  provider's resolved hosts and any extra hosts in Settings. Apps without provider
  hosts have no public TCP or UDP access except DNS when switched off.
- Apps and agents can ask for temporary local network or Internet access, or ask to
  open privacy settings, through `Revoke.exe --request` or `revoke://request`.
  Revoke shows a confirmation prompt and identifies the requesting app where possible.
- A Windows VM integration suite exercises live firewall rules, app-version changes,
  access requests, temporary grants, and their expiry, and captures panel and prompt
  screenshots for review.

### Fixed

- Firewall rules skip temporary updater programs that do not end in `.exe`.
- Firewall rules expand short Windows executable paths before adding rules for
  updater processes.
- Revoke now extends existing local-network and Internet blocks to new executable
  paths after an app updates, and disables new inbound allow rules, using its admin
  helper without opening the old blocks.
- Internet host resolution no longer reads Windows' DNS cache through an undocumented
  native API. Add any uncommon provider hosts explicitly in Settings.
- Access requests and helper calls now bound incoming lines and time out stalled
  senders. Temporary grants keep retrying after their deadline if the helper cannot
  restore a block at that moment.
- Malformed saved settings with null collections no longer prevent Revoke from starting.
- Internet status checks account for disabled and incomplete firewall rules, and
  failed grants no longer report success to the requester.
- All Access and Revoke all watched include the Internet column, so an app cannot
  keep unrestricted public connectivity after either action.
- A repackaged build no longer marks an identical installed admin helper as outdated
  because ZIP extraction changed its file timestamp. Automatic firewall repair now
  checks the helper's content identity.
- Installing a checkout no longer deletes VM test reports or copies test artifacts
  into the app's install folder.

## [0.4.1] - 2026-10-25

### Fixed

- With services set to start on demand, a watched app's service that Windows started
  without the app (at boot, or during an app update that set it back to Automatic, as
  ChatGPT's CodexSandboxService was) kept running. Revoke now stops a watched app's
  service whenever the app itself isn't running, and opening the app starts it again.

## [0.4.0] - 2026-10-23

### Added

- Column switches in the WATCHED header revoke a column for every watched app.
  Switching back on restores access or opens Windows Settings; Running never launches
  apps in bulk.
- All Access switches for each app and all watched apps revoke access while leaving
  Running untouched. Clicking an already off switch does nothing.

### Changed

- Revoke uses about a third of the CPU it did while it waits in the tray. In a Windows 11
  on Arm virtual machine with Claude and ChatGPT open, it used 1.4 seconds of every 30
  (4.7% of one core), and now uses 0.5 (1.7%). It still looks every two seconds, so it
  notices an app starting, quitting, or registering its links again as quickly as before.
  It reads links and firewall rules again only when Windows says they changed, lists
  processes in one call and opens only new ones, asks only about apps' own services, and
  reads installed apps again only when one is installed, updated, or removed.

### Fixed

- The panel follows a switch between light and dark mode while Revoke runs. The line
  under each app, the section titles, and the switch markers kept the colors of the
  mode Revoke started in, so after switching to light they were nearly white on white.
- ChatGPT's logo shows in light mode. Revoke used each app's Store logo, which for
  ChatGPT is white, drawn for its blue tile. It now uses the logos the taskbar shows,
  with the version drawn for light backgrounds in light mode.
- The gray text in the panel, the line under each app, the section titles, and the
  footnote, is darker in light mode, at least 4.5:1 against the card. It measured
  about 3.3:1.
- Opening the panel with a click no longer puts a keyboard focus ring on the Settings
  button. Opening it from the keyboard still does.
- Updating the admin helper no longer fails with "The process cannot access the file"
  while the old helper's process, or a virus scanner, still holds its file. Windows won't
  overwrite a file in use but lets it be renamed, so the old file now moves aside and is
  deleted once it's free, at the next restart at the latest.
- Closing a watched app's last window also stops its services through the installed
  admin helper when needed, including when the app exits completely. Services can
  start again when the app needs them without switching Service off in Revoke.
- Restoring network access tolerates inbound firewall rules removed by an app update.
- Panel sizing now reserves room for every switch column and the app name.


## [0.3.1] - 2026-10-10

### Changed

- Cursor, Windsurf and Devin Desktop, Zed, VS Code, VS Code Insiders, VSCodium, Void,
  Kiro, Trae, Google Antigravity, and the GitHub Copilot app are watched by default, like
  Claude and ChatGPT, as in Revoke for macOS 1.3.1. Where the signer is a company with
  lots of other software (Microsoft, GitHub, Amazon, Google) or the app isn't signed,
  Revoke goes by the folder it installs into, so Word and GitHub Desktop aren't watched.
  Agent extensions run with their editor's access, so watching the editor covers them.

## [0.3.0] - 2026-10-09

### Added

- **When a watched app quits**, in Settings: once the last open app from a developer
  quits, Revoke switches off links, startup, and the privacy switches for all of that
  developer's watched apps, as Revoke for macOS does. Off by default.
- **Give back** under a new Links section in Settings, which gives every app its own
  links and files back, as uninstalling does.
- A log of everything Revoke does, in `%LOCALAPPDATA%\Revoke\Revoke.log`: each change,
  each automatic stop, and each link it stood in for, with what you answered.
- A line under ChatGPT ("Includes Codex"), Claude's Claude Code ("Runs Claude's Code
  tab"), and Codex Computer Use, saying what each is, in the panel and Settings.

### Changed

- When a command opens a link, like `curl` or a script in a terminal, the question says
  which app it runs in: "A command (curl.exe) in Windows Terminal".
- Buttons and menus use Windows' sentence case: **Revoke all watched**, **End all
  tasks**.
- Lists in messages use the serial comma: "Claude, ChatGPT, and Claude Code".
- Claude Code installed with winget is named Claude Code.
- Settings says what Windows doesn't let Revoke do about links and about one program
  driving another.

### Fixed

- Switching Network off, and Revoke all watched, failed with "Disable rule {…}: Invalid
  object path" for any app with inbound firewall rules, such as Claude's and ChatGPT's
  "allow access" rules, so those rules stayed on. Revoke now finds each rule by its ID and
  switches it off and back on. Update the admin helper in Settings after installing.
- Building from a fresh checkout with `scripts\install.ps1` or `scripts\release.ps1`
  failed because the helper's packages weren't restored.

## [0.2.0] - 2026-10-09

### Added

- A **Links** column. Web pages, emails, documents and other apps can open an agent with
  a link (`claude://`, `codex://`, `claude-cli://`) or a file (`.skill`), carrying
  instructions for it, even while it's stopped. Switched off, Revoke opens in the app's
  place, shows the whole link and what's opening it, and opens the app only if you say
  so. It needs no admin, keeps working while Revoke isn't running, and takes links back
  when an app registers them again. Revoke All Watched and the automatic stops switch it
  off too.
- **End task** when you right-click a running app in the panel: it stops the app,
  everything it started, and its service, like switching Running off. Handy for an app,
  or a helper it left behind, running with no window to close.
- **End All Tasks**, beside Revoke All Watched and in the tray menu: it stops every
  watched app that way, and leaves the other switches as they are.

### Changed

- Uninstalling puts every app's links back.

## [0.1.6] - 2026-10-08

### Fixed

- The note after Revoke acts on its own now says what it did, like "Stopped Claude
  when its last window closed", instead of "Revoked access" for everything. An app
  that quit by itself is no longer reported as stopped.

## [0.1.5] - 2026-10-08

### Added

- Right-click an app in the panel to hide it from the list of other apps that can
  capture the screen, like Snipping Tool, or to watch it or stop watching it. Hiding
  doesn't change the app's access. Hidden apps are listed in Settings, with a Show
  button to bring each one back.

## [0.1.4] - 2026-10-08

### Added

- The panel shows a banner when the admin helper isn't running, with a Start button,
  and when it's out of date, or not installed while an option needs it. Settings marks
  a stopped helper in red.

### Changed

- New installs stop watched apps when their last window closes, and set their services
  to start only when the apps start them (once the admin helper is installed), by
  default. Existing settings are kept.

### Fixed

- With services set to start on demand and the helper stopped, every refresh waited
  1.5 seconds for the helper.

## [0.1.3] - 2026-10-08

### Added

- Settings > General > **Apps' services start only when the apps start them**: sets
  watched apps' services, like Claude's CoworkVMService, from Automatic to Manual, so
  they no longer start with Windows but the apps can still start them. For packaged
  apps' services this is written to the registry by the admin helper, and written again
  if an app update sets it back. Update the helper after installing.

### Changed

- Tooltips stay open while hovered instead of closing when the panel refreshes.
- The Service column shows whether the service is running: a green dot while it runs,
  a grey ring while it's stopped.
- The Service tooltip says how the service really starts, read from Windows: with
  Windows, or only when an app starts it, and whether Windows starts it on request.

## [0.1.2] - 2026-10-07

### Fixed

- Revoke started from a terminal inside another app, like Claude Code's or Codex's,
  inherited that app's container, so Windows kept its settings, its "Open at sign-in"
  entry, and its privacy and startup changes in that app's private storage, where they
  did nothing. Revoke now notices when it starts and relaunches itself outside, and the
  install scripts start it through Explorer.

## [0.1.1] - 2026-10-07

### Fixed

- Running now shows on while an app's service is running, even with the app
  closed, and the row says "Service running". Switching Running off stops the
  service too, without admin for packaged services like Claude's, and so does
  stopping an app automatically when its last window closes. Service now means
  whether the service may run at all.

## [0.1.0] - 2026-10-07

### Added

- A notification-area panel with a switch per app for Running, Startup, Service,
  Screen capture, Camera, Microphone, Location and Local network. The tray lock opens
  while a watched app is running.
- Switching Running off stops the app and every process it started. Helpers an app
  starts, like Codex's or Claude Code inside Claude, show in its row and stop with it.
- Startup matches Task Manager's Startup apps. Service covers Windows services an
  app installed: switching it off stops the service and keeps it stopped until you
  switch it back on, after asking, since that can break the app.
- Privacy switches for screen capture, camera, microphone and location, with a dot
  while one is in use. Switching one on opens Settings, where only you can grant it.
- Local network: switches off the firewall rules that let your network reach an
  app, and blocks it from devices on your network.
- Revoke All Watched, and automatic stops when an app's last window closes, after a
  time limit, or when the PC locks or sleeps.
- An admin helper, installed once from Settings, that makes firewall and service
  changes for Anthropic's and OpenAI's apps without a UAC prompt each time.
- Apps signed by Anthropic and OpenAI are watched by default.
- A one-line install, update and uninstall in PowerShell.

[0.8.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.8.0
[0.7.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.7.0
[0.6.1]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.6.1
[0.6.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.6.0
[0.5.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.5.0
[0.4.1]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.4.1
[0.4.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.4.0
[0.3.1]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.3.1
[0.3.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.3.0
[0.2.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.2.0
[0.1.6]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.6
[0.1.5]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.5
[0.1.4]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.4
[0.1.3]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.3
[0.1.2]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.2
[0.1.1]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.1
[0.1.0]: https://github.com/benjweaver/revoke-windows/releases/tag/v0.1.0
