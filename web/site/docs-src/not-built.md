# What is not built

Each product page already says what is missing in that area. This is the short list of the
largest absences and limits, so a plan does not assume them. Updated December 2026.

## Blocking on Windows and macOS

| Area | The limit |
| --- | --- |
| Kernel enforcement | The Windows minifilter and the macOS Endpoint Security extension build in CI but are not signed or loaded. On those systems USB, network-share, Bluetooth, messaging-app and file-transfer rules are recorded, not stopped (macOS does not see USB or network-share copies at all); Linux blocks them. Signing needs Microsoft and Apple. |
| App control | Windows prevents a launch only through the AppLocker or WDAC policy the console generates; otherwise Windows and macOS end a disallowed program about a second after it starts. |
| Screen capture | No system prevents a capture. Saved screenshots are read and moved to the vault; a clipboard image is cleared on Block. |
| Print watermark on Windows | Needs a print-path plugin that is not built. Linux and macOS stamp PostScript and text jobs. |

The browser, AI prompts, email, the clipboard, print, git push and a paste into a Remote
Desktop session are enforced on all three systems. The per-OS table is the
[support matrix](../../../docs/SUPPORT_MATRIX.md).

## Out of scope

These are product-boundary decisions, not gaps waiting to be filled.

| Area | What you do not get |
| --- | --- |
| Network DLP | No inline inspection of general network traffic. The agent's optional AI proxy judges calls to named AI APIs only. |
| Email gateway | No mail-transport inspection. Email is covered in webmail and the Outlook add-in. |
| Mobile | No native mobile agent. |
| MDM | Not an MDM. Enrol through Intune, Jamf or similar; DSS One reads their posture. |
| Network vulnerability scanner | Vulnerabilities are matched on the device against a catalogue you import. Nothing scans the network for open services. |

## Named and not built

| Area | What is missing |
| --- | --- |
| macOS OS updates | Missing updates are found; installing them through an MDM is not built. |
| Rights management for outside recipients | The Encrypt verdict protects a file for the workspace's own devices; a file that travels to someone outside and stays revocable is not built. |
| Databases other than PostgreSQL | MySQL and SQL Server sampling, S3 and warehouses are not scanned. |
| VDI | Virtual-desktop channel controls are not built. |
| Region failover | Regions route downloads; the control plane does not fail over between regions. Replication and HA are documented, not automated. |
| Editions and entitlements | Choosing an edition does not yet change entitlements or invoices automatically. |
| Several console forms | Infrastructure changes, network devices, the advisory catalogue, registries, clusters, the admission policy, regions and air-gap import and export are API-only. |

## Built, not yet proven for real

| Area | What has not happened |
| --- | --- |
| Independent audit | No third-party penetration test or certification yet. |
| Live tenants | Cloud, EDR, hypervisor, network-device and cloud-provider connectors are tested against fakes of the vendors' documented APIs, not live tenants. |
| Scale | Sizing is a model; no 100,000-endpoint load test, soak or chaos test. |
| Real fleets | The Windows and macOS code paths and the installers have not been pushed through Intune, GPO/SCCM or Jamf to real machines. The Helm chart has not been installed on a live cluster by the project. |
