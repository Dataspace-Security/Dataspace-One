# ADR 0022: Bluetooth, messaging-app and screenshot channels (Linux)

Status: accepted, 2026-12-09.

## Context

Three ways data leaves a laptop had no sensor at all:
- a file sent to a phone over Bluetooth;
- a file uploaded through a desktop messaging app (Slack, Teams, Discord,
  Signal, Telegram, WhatsApp, Zoom and similar);
- a screenshot.

All three read or write files on the person's own disk, which the mount
enforcer does not mark: it gates only removable and network mounts.

## Decision

**Bluetooth and messaging apps: a file gate on the home filesystems.**
- `verdict.StartAppGate` marks, with `FAN_OPEN_PERM`, the mounts holding
  people's home folders and `/tmp`. The removable and network mounts the
  mount enforcer gates are left to it.
- A synchronous prefilter, run before any goroutine or decision, allows every
  process that is not a listed sender. It does this with one cached readlink
  of `/proc/<pid>/exe` per process.
- The senders are:
  - Bluetooth: `obexd`, `bluetooth-sendto`, `blueman-sendto`,
    `bluedevil-sendfile`;
  - messaging apps: Slack, Teams, Discord, Signal, Telegram, WhatsApp
    clients, Zoom, Skype, Element, Mattermost, Rocket.Chat, Wire and Viber.
- For a sender, these opens are allowed without a decision:
  - paths with a hidden component, which covers the app's own profile,
    cache and runtime files;
  - system trees;
  - empty files, such as a download being created.
- What is left is a person's documents. Each is decided like any other
  request:
  - channel `bluetooth` (destination kind `personal`) or `messaging`
    (destination kind `external`, with the app as the destination);
  - a deny fails the app's open, which stops the send.
- It fails open, like every gate: errors, overload and the hard deadline all
  answer allow.

**Screenshots: a notification watch.**
- A `FAN_CLASS_NOTIF` group watches `FAN_CLOSE_WRITE` on the same mounts.
  Nothing waits on it.
- An image saved by a screenshot tool becomes a `screenshot` observation, and
  the decision loop reads it with OCR. The tools are GNOME, Spectacle,
  Flameshot, grim, ksnip, scrot, maim and others; for the desktop shells, the
  path must also name a screenshot.
- Block moves the saved file into the quarantine vault (`shouldQuarantine`),
  where an administrator can release it. A screenshot cannot be un-taken.

**Each sensor runs only while a policy names its channel** (`Bundle.Names`).
- On a machine without such a policy, no open goes through the app gate.
- The sensors run in monitor mode too: the verdict is recorded and the open
  allowed.

## Consequences and limits

- Linux only. Windows needs the minifilter, and macOS needs Endpoint Security.
- Text typed or pasted into a messaging app is not seen.
- A screenshot only copied to the clipboard is not seen.
- A sender not on the list is not seen.
- While the app gate runs, every open on a home filesystem makes a round trip
  to the agent. The prefilter keeps each one to microseconds for other
  processes, but it is a cost, so the gate is opt-in through the policy.
- A policy with no channel list applies to these channels' events but does
  not start the sensors.
- The kernel halves need root and have not been run on a live machine. The
  rules, the prefilter and the decision path are tested.
