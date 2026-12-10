# Console help: Protect

What the agents look for and what they do about it. Other sections:
[Home and Incidents](console-home-incidents.md), [Devices](console-devices.md),
[Reports](console-reports.md), [Settings](console-settings.md).

What a rule can actually stop depends on the channel and the operating system. Read the
[support matrix](../SUPPORT_MATRIX.md) before switching a rule from monitor to enforce:
Linux blocks USB, network-share, Bluetooth, messaging, file-transfer and app launches through fanotify; Windows and
macOS block the browser, AI prompts, email, clipboard, print and git push in user mode, and
record the rest until their kernel components are signed.

### Policies (`/policies`)
The rules. A rule matches a channel, data types or labels, a destination, an operation, the
true file type, and context conditions (business hours, on or off the corporate network,
site and country, the person's risk band, the device's compliance, the file's owner or
department), and applies a verdict: allow, log, warn, justify, approve, block, quarantine or
encrypt, with optional redaction or macro stripping. Rules can be scheduled (active from,
active until). Saving warns, without blocking, when a rule can never decide (a broader,
stricter rule always wins) or conflicts with another. Simulate a change against past events
before publishing. Templates (`/policy-templates`) are ready-made rules grouped into packs,
the DPDP Act 2023 pack first. Signed bundles are listed under `/bundles`.

### Publish & rollout (`/rollout`)
How far the current policy bundle has spread through the rollout rings, whether it may
widen, and the three things you can do: promote it, halt it, or roll it back.

### Data types (`/data-types`)
What the detectors recognise. Tabs: **All data types** (the built-in detectors and
classifiers, with a sample tester), **Your documents** (`/data-types/fingerprints`:
fingerprints of your own documents), **Your patterns** (`/data-types/detectors`: custom
detectors) and **Your records** (`/data-types/datasets`: exact data matching against a
dataset you upload, stored salted and hashed).

### Destinations (`/destinations`)
Named lists of websites and services ("GenAI services", "Personal webmail") that many
policies refer to instead of each repeating the domains. A change reaches every policy that
names the list at the next publish.

### Device control (`/device-control`)
Rules for USB storage and printers, with a per-system statement of what the agent can stop
and what it can only record (USB storage is blocked on Linux and recorded on Windows; macOS
does not see it yet). Devices seen are listed so you can allow one by serial.

### Adaptive (`/adaptive`)
Owners, admins and auditors. The watchlist and "stricter on repeat": both off until the
owner switches them on, and both only ever make a policy stricter for a fixed time. Nothing
extra is collected.
