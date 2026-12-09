# ADR 0021: a per-session helper for the clipboard (Windows, Linux, macOS)

Status: accepted, 2026-12-09.

## Context

The Windows agent runs as a SYSTEM service, in session 0. Each signed-in
person's clipboard belongs to their own session, and a service cannot open
it. The clipboard collector, written as if it could, would have watched
session 0's empty clipboard: no copy was ever seen, and blocking was
impossible.

## Decision

- **`dssone-session.exe`** is a small Windows GUI program, so no console
  window opens. It starts in every person's session at sign-in from an
  all-users `Run` value. The MSI writes that value, and so does the agent's
  `install` for the one-line installer.
- **It watches the clipboard** by polling the sequence number every 250 ms
  and reading the text, capped at 1 MB. It sends each copy, with the
  foreground executable, to the agent on `\\.\pipe\dataspace-dlp-session`
  (`internal/sessionipc`).
- **The agent decides.** The pipe is first-instance only and open to signed-in
  users. The agent names the person from the client process's token, never
  from anything the helper says. It decides and records the copy like any
  other observation (the clipboard channel, or ai_prompt when a desktop AI
  client has focus), then answers.
- **On a block, the helper clears the clipboard**, but only while it still
  holds that copy: the sequence number is checked with the clipboard open.
  It then shows the policy's message, or a default one, at most one dialog at
  a time.
- **The session-0 collector stands down** when it finds itself in session 0.
  A per-user agent (`install -user`) runs in the person's session and keeps
  monitoring there.
- **The same program handles the double-click** on `.dssenc` files
  (`dssone-session open`), so opening one shows no console either.

## Linux and macOS (added 2026-12-09)

These systems have the same problem: the agent runs as root with no display,
and the clipboard belongs to each person's desktop session. The same helper
logic (`internal/sessionhelper`) runs there as `dssone-agent session`.
- **Starting it:** `/etc/xdg/autostart/dssone-session.desktop` on Linux, and
  the LaunchAgent `com.dataspace.dssone.session` on macOS, which launchd
  restarts if the helper ends.
- **The channel:** it talks to the agent over `session.sock`, beside the
  browser channel's socket. The kernel names the caller (`SO_PEERCRED`,
  `LOCAL_PEERCRED`), and an unidentified connection is refused.
- **Reading and clearing the clipboard:** with the desktop's own tools.
  - macOS: `pbpaste` and `pbcopy`.
  - Where an X display is reachable: `xclip` or `xsel`. That includes GNOME
    on Wayland through XWayland, whose clipboard Mutter keeps in step, and
    avoids `wl-paste` opening a window on every read there.
  - Other Wayland desktops: `wl-paste` and `wl-copy`.
  - The Linux packages recommend these tools.
- **How changes are seen:** there is no change counter, so a change is
  detected by content every 750 ms. A clear checks that the content is still
  the blocked copy. A copy made in the instant between that check and the
  clear is lost.
- **The person is told** by a desktop notification (`notify-send`, a macOS
  notification).
- **AI apps:** the app in front is read where the desktop says: `xprop` on
  X11 and XWayland, and `lsappinfo` on macOS, which needs no Accessibility
  permission. A copy in a desktop AI app (ChatGPT, Claude, Copilot,
  Perplexity and the Linux clients) is then an `ai_prompt`. On a Wayland
  desktop with no X display it stays unknown, because Wayland does not say.
- **The service keeps a helper running here too** (`sessionwatch.go`, as
  root).
  - It lists the people signed in to a desktop (`internal/desktop`: a Linux
    process with a display in its environment; on macOS, the console user).
  - It matches helpers to them by the uid the socket's kernel credentials
    give.
  - It starts a missing helper: on Linux as the person, in their session;
    on macOS through `launchctl kickstart` of the LaunchAgent.
  - A helper that ends while its person is signed in is filed as a
    `session_helper_missing` tamper report, as on Windows.

## Consequences and limits

- The check runs after the copy. A paste made in the gap between copying and
  the agent's answer gets through, and that copy is still reported. The gap
  is normally under a second.
- While the agent is unreachable, copies are not checked (fail open). The
  helper reconnects every 5 seconds.
- The service keeps a helper in every signed-in session (`sessionwatch.go`,
  every 30 seconds):
  - Sessions already open when the service starts (an install or upgrade with
    people signed in) get one at once, started as that person with
    `WTSQueryUserToken` and `CreateProcessAsUser`.
  - A new sign-in has two minutes for the Run entry to start it, then the
    service does.
  - Each helper connection is tied to its session through the pipe client's
    process.
- A person can end their own helper, since it runs with their rights. If it
  stays gone 20 seconds while they are still signed in, the service files a
  `session_helper_missing` tamper report (administrators are notified) and
  restarts it. A helper the service started that does not connect within two
  minutes is reported the same way, once, and retried. Copies made while it
  was gone were not checked.
- Signing out is not reported: a session that leaves the list is forgotten.
- Text only. Images and files on the clipboard are not inspected, as before.
- Not yet run on Windows. It compiles and vets for windows/amd64 and 386 on
  every change.
