# Remote connect

Remote connect lets a technician see a device's screen to help the person
using it, and, if that person allows it, use the mouse and keyboard. It is a
help-desk tool. DSS ONE does not track employees, and remote connect cannot
be used to watch anyone without their knowledge:

- the person is shown a **verified technician card**: name, organisation,
  email, initials and the reason or ticket the technician typed. They choose
  Allow or Deny. **If they do not answer within 60 seconds, the answer is no.**
- while a session lasts, an **always-visible banner** with a **Disconnect**
  button sits at the top of the screen, and a **coloured frame** surrounds it:
  amber while the technician can only see, red while they have control.
- a session is **view-only**. Control is a second question the person answers
  on the banner, and they can take it back at any time ("Stop control").
- there is no hidden tray icon, no screen blanking and no "silent" mode.
- every session has an **audit entry** (`remote.session.closed`) recording
  the technician, device, reason or ticket, the person's answer and the
  desktop account that gave it, start and end, length, capabilities granted
  and used, and who ended it.

This guide covers turning it on, the user-session helper, and the TURN relay.

## What works where

| Platform | Status |
| --- | --- |
| Linux, X11 desktop | **Works end to end.** Consent card, banner and frame, screen capture (X11 `GetImage`), input (XTEST), WebRTC peer. Tested against a headless Xvfb server, including the card answered by a synthetic click, frames reaching a WebRTC peer and a pointer move landing. |
| Linux, Wayland desktop | **Not supported yet.** Capture needs the desktop portal (ScreenCast), which is not built. The helper reports this and the agent refuses sessions; nothing is shown or shared. |
| Windows | **Compiles only.** Capture (GDI `BitBlt`) and input (`SendInput`) are written and have never run; DXGI desktop duplication is not built. The consent card and banner are **not built**, so the agent refuses every session on Windows: no banner, no session. |
| macOS | **Not started.** ScreenCaptureKit needs native code. The helper reports no support and the agent refuses sessions. |

File transfer (`remote.files`) and the remote shell (`remote.shell`) exist as
permissions and in the session grant, but no device implements them; the
console offers neither.

Session **recording** is not available. The schema, the grant and the
consent card carry it (the person would be told first, and the session row
says when a recording expires), but nothing captures a recording, so the
server refuses to switch it on rather than tell a person they are being
recorded when they are not.

## Turning it on

1. The **owner** opens Settings → Security controls and switches on both the
   Remote connect capability and the Remote connect card's "Allow remote
   connect in this workspace". Each asks for step-up (a fresh second factor
   and a reason). While either is off, no role can start a session — the
   owner's included — whatever permissions say. Switching either off ends
   every session in progress. The capability is also what each device holds
   in its signed ops document: a device refuses a session while its copy says
   off, and the server stops handing a device grants, signals and TURN
   credentials the moment it is off.
2. Decide who may ask. The permissions are `remote.view`, `remote.control`,
   `remote.files` and `remote.shell`. Among the built-in roles only the
   owner holds them; give a help-desk team a custom role (Settings → Roles)
   with `remote.view` and, if they need it, `remote.control`. An elevation
   (break-glass) never adds them.
3. Asking for control (or a shell) asks the technician for step-up when the
   session is requested.

A session needs a signed-in console session; API keys cannot start one.

### Unattended access

For a server or kiosk with nobody at it:

1. The owner turns on "Allow unattended sessions" (step-up) and tags the
   device **server** or **kiosk** in its device panel. A laptop is never
   tagged.
2. A technician asks with "Unattended" ticked. The request waits in
   **Change approvals** (`remote.unattended`) for a second person who holds
   `remote.view`; the requester can never approve their own, and a workspace
   cannot make this action one-person.
3. Once approved, the technician presses **Connect now** on the session page.
   No consent card is shown, but the banner and frame still are, and the
   owners are notified (`remote.unattended`, always on).

## The user-session helper

The agent runs as a service and cannot show a window on, capture or drive a
person's desktop. `dssone-remote-helper` does that, in each person's own
session:

- installed by the Linux packages at `/usr/bin/dssone-remote-helper`, and
  started at sign-in by `/etc/xdg/autostart/dssone-remote-helper.desktop`;
- connects to the agent over a local socket next to the browser channel's
  (`/run/dssone/remote.sock` for a system agent; the kernel names the account
  on the other end, and the helper refuses a socket not served by root or by
  itself);
- does nothing until the agent hands it a grant the agent has verified under
  the tenant key it pinned at enrolment, and nothing more until the person
  says yes.

The agent only talks to a helper the operating system places in the session
active at the console, and refuses when it cannot tell. On Linux that is the
active seat0 session according to logind (`loginctl`): a local X11 or Wayland
user session, whose uid must be the socket peer's. No logind, a login screen
or no graphical session means no helper. On Windows the helper pipe's client
process must run in the session attached to the console
(`WTSGetActiveConsoleSessionId`). What the helper says about its own account
is never believed.

The check is per account, not per process: any program running as the person
signed in at the console can connect as the helper. That is the operating
system's own boundary -- the same account can already read that person's screen
and files -- so it is accepted, not closed. Anything running as a different
account, or as root/SYSTEM, is refused.

Check a desktop with `dssone-remote-helper -check`.

If no helper able to show the banner is connected (nobody signed in, a
Wayland session, Windows or macOS), the session ends at once with "Nobody is
signed in at the device, or its desktop cannot show the request".

## How a session flows

1. The technician asks (reason or ticket). The server creates the session,
   generates a 32-byte **grant token**, and queues a `remote_session` command
   carrying a **grant signed with the tenant's bundle signing key** (the key
   the agent pinned; context `dssone-remote-grant:v1`). The grant names the
   device, the technician card, the reason, the capabilities that may be asked
   for, and the SHA-256 of the token. The token itself goes only to the
   technician's browser, once, and is kept in that tab's memory.
2. The agent verifies the grant, picks the helper, reports `prompted`, and the
   helper shows the card. The answer is reported as `accepted`, `denied` or
   `timed_out`. The server enforces the same deadlines (30 s for the device to
   ask, 60 s + 10 s grace for the answer), so a device that never answers
   cannot leave a session hanging.
3. On yes, the browser fetches its ICE servers, creates an `RTCPeerConnection`
   with two data channels (`ctl`, `screen`), and posts its offer. The agent
   relays it to the helper, which answers. Both descriptions are complete (no
   trickle).
4. The browser sends the grant token over the data channel. The helper checks
   its hash against the signed grant before it sends one frame or accepts one
   input event. Holding the signalling channel is not enough.
5. Frames are JPEG, chunked on the `screen` channel (unchanged frames are
   skipped). Input travels on `ctl` and is applied only while the person has
   granted control.
6. Either side ends it: the technician (End session), the person
   (Disconnect), the session's two-hour limit, or the owner switching remote
   connect off.

Why JPEG on a data channel rather than a video track: a WebRTC video track
needs a VP8/H.264 encoder, and every Go one wraps a C library. That would end
the helper being one static, cross-compiled binary. A video track is the
upgrade path; the viewer already plays one if offered.

### Secrets

- The grant token is stored only as its SHA-256, cleared when the session
  ends; it travels in the `X-Remote-Grant` header, never a URL.
- SDP (which carries ICE credentials and DTLS fingerprints) sits in the
  `remote_session_signals` mailbox only until the other side has read it, and
  every row of a session is deleted when it ends.
- TURN credentials are derived per request and never stored.
- None of these is logged or written to the audit log; pion's own logging is
  held to errors. The tests assert it.
- WebRTC generates fresh DTLS keys for every peer connection: the media keys
  are per session by construction.

## The TURN relay (coturn)

Without a relay, the browser and the device connect only when one can reach
the other directly (same network, or through NAT that STUN can open). A TURN
relay on the control plane makes it work across networks. Nothing here is
deployed automatically.

Credentials use coturn's **TURN REST API** scheme: the username is
`<unix expiry>:<session>-<side>` and the password is
`base64(HMAC-SHA1(secret, username))`. The control plane mints them per
session side, valid until the session's own expiry (at most two hours).

### coturn

`/etc/turnserver.conf`:

```
listening-port=3478
tls-listening-port=5349
fingerprint
use-auth-secret
static-auth-secret=<the same value as DLP_REMOTE_TURN_SECRET>
realm=turn.example.com
cert=/etc/letsencrypt/live/turn.example.com/fullchain.pem
pkey=/etc/letsencrypt/live/turn.example.com/privkey.pem
# Relay only to the public internet; never into the control plane's own
# networks.
no-multicast-peers
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
min-port=49160
max-port=49200
no-cli
no-tlsv1
no-tlsv1_1
```

Open UDP and TCP 3478, TCP 5349, and UDP 49160–49200 to the relay.

Generate the secret once (`openssl rand -base64 48`) and keep it in your
secret store. Never put it in a ticket or a log.

### The control plane

```
DLP_REMOTE_STUN_URLS=stun:turn.example.com:3478
DLP_REMOTE_TURN_URLS=turn:turn.example.com:3478?transport=udp,turns:turn.example.com:5349?transport=tcp
DLP_REMOTE_TURN_SECRET=<secret>
```

Security controls says "No TURN relay is configured" while the URLs or secret
are missing.

## Data

Migration `0115_remote_connect.sql`: `remote_connect_settings`,
`device_remote_tags`, `remote_sessions` (one live session per device; the
app cannot delete a session row) and `remote_session_signals`, all with
forced row-level security. It adds `remote.unattended` to the change-approval
actions and the `remote.unattended` notification kind, restating both lists
whole.
