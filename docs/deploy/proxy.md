# Agents behind a proxy, including PAC and WPAD

How the agent reaches the control plane through a corporate proxy. The same setting is
used by every agent command (`install`, `enroll`, `run`) and by the Ansible role
(`dssone_proxy`), the Intune and GPO packages, and the Linux packages' `PROXY=` setting.

## The setting

`-proxy <value>` on the command line (saved at install), else the `DSSONE_PROXY`
environment variable, else `HTTPS_PROXY`, else the operating system's proxy or its PAC.

| Value | Meaning |
|---|---|
| `host:port` or a URL | A fixed proxy. `user:pass@` in the URL is sent to the proxy. |
| `pac:<url>` | A proxy auto-config file at an `http`, `https` or `file` URL. |
| `wpad` | Web Proxy Auto-Discovery by DNS: `http://wpad/wpad.dat`, then `http://wpad.<this machine's domain>/wpad.dat`. |
| `none` | Connect directly. |

With no setting, the agent reads the operating system:

- **Windows:** the WinHTTP auto-config URL or auto-detect flag, else the machine-wide
  Internet Settings `AutoConfigURL`, else the fixed system proxy.
- **macOS:** the auto-config URL or auto-discovery from `scutil --proxy`, else the fixed
  proxy.
- **Linux:** the environment (`HTTPS_PROXY`); Linux has no system PAC setting.

## How a PAC file is used

- It is fetched **directly** (never through a proxy), with a timeout and a size limit, and
  kept for a while; a failed refresh keeps the last good copy for a limited time.
- It runs in a small sandboxed interpreter inside the agent, not a full JavaScript engine:
  the language subset real PAC files use and the standard helper functions
  (`dnsDomainIs`, `shExpMatch`, `isInNet`, Microsoft's IPv6 "Ex" variants), with no I/O
  beyond the PAC DNS helpers, and a step, depth and size budget so a broken or hostile
  file stops within milliseconds.
- An answer like `PROXY a:3128; PROXY b:3128; DIRECT` is a fallback list: the first entry
  that accepts a connection is used and remembered for a while.
- If the PAC cannot be fetched or run at all, the agent connects directly if it can, else
  through the fixed proxy. A missing PAC never cuts a device off from its control plane,
  and never silently bypasses a proxy either.
- Credentials in a `pac:` URL (`pac:https://user:pass@wpad.corp/proxy.pac`) are not sent
  to the PAC server; they are attached to each proxy the PAC names.

## Not supported

WPAD discovered through DHCP (option 252), and per-user (HKCU) PAC settings on Windows. The
agent runs as a service, so it reads machine-wide settings.

## Isolation

While a device is isolated the agent keeps the control plane and its proxy reachable; see
[AGENT.md](../AGENT.md#device-isolation-what-stays-reachable).
