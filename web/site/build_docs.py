#!/usr/bin/env python3
"""Publish the repository docs into web/site/docs.

The console links to /docs/. These pages are the product guide, the console
help, every feature file, every deploy guide, and every support runbook, in the
docs chrome. It also keeps web/site/llms.txt's docs list and the sitemap in step.
Run from anywhere: python3 web/site/build_docs.py
Then check links: python3 web/site/check_docs_links.py
"""

import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "web" / "site"
DOCS = SITE / "docs"
ORIGIN = "https://one.dataspacesecurity.com"

# group, sidebar title, url path, source, one-line description
# path "" is the overview, which this script writes itself.
PAGES = [
    ("First steps", "Overview", "", None, "What the product is, and every page on this site."),
    ("First steps", "User guide", "guide/", "docs/USER_GUIDE.md", "What an owner, an analyst, an auditor and an employee can do, and what blocks on each OS."),
    ("First steps", "Get started", "get-started/", "web/site/docs-src/get-started.md", "Enrol one laptop, publish a monitor bundle, invite the team."),
    ("First steps", "Sign in and workspaces", "sign-in/", "docs/help/signing-in-and-workspaces.md", "Every door on the sign-in card, and how a workspace is created."),
    ("First steps", "Feature catalogue", "catalogue/", "docs/FEATURES.md", "Shipped and partial, counted by area, and what is genuinely left."),
    ("First steps", "Support matrix", "support-matrix/", "docs/SUPPORT_MATRIX.md", "What each channel does on Windows, macOS and Linux: enforce, monitor or absent."),
    ("Console help", "Home and Incidents", "help/incidents/", "docs/help/console-home-incidents.md", "Home, incidents, events, requests, approvals, self-service, insider risk, and the employee pages."),
    ("Console help", "Protect", "help/protect/", "docs/help/console-protect.md", "Policies, rollout, data types, destinations, device control, adaptive."),
    ("Console help", "Devices", "help/devices/", "docs/help/console-devices.md", "Devices, patches, infrastructure updates, coverage, software, scripts, data at rest, remediation, baselines."),
    ("Console help", "Reports", "help/reports/", "docs/help/console-reports.md", "Compliance, reports, insights, audit log, data flow, report packs."),
    ("Console help", "Settings", "help/settings/", "docs/help/console-settings.md", "Every Settings tile: who sees it and what it does."),
    ("Product", "Detection and classification", "detection/", "docs/features/01-detection-classification.md", "What the endpoint recognises, and how confidence is scored."),
    ("Product", "Channels", "channels/", "docs/features/02-data-channels.md", "Where data can leave, and which of those paths are watched."),
    ("Product", "AI usage", "ai/", "docs/features/03-ai-native-dlp.md", "Prompts, uploads, and assistants."),
    ("Product", "Policies", "policies/", "docs/features/04-policy-enforcement.md", "Rules, bundles, monitor and enforce, and what a verdict does."),
    ("Product", "Incidents and risk", "incidents/", "docs/features/05-incident-response-risk.md", "How an analyst works what the agent reported."),
    ("Product", "Fleet", "fleet/", "docs/features/06-fleet-visibility.md", "What is on a device, and what the agent reports about it."),
    ("Product", "Device management", "devices/", "docs/features/07-device-management-mdm-uem.md", "What this product does not try to be an MDM for."),
    ("Product", "Patch management", "patches/", "docs/features/08-vulnerability-patch-management.md", "Patch deployment, and what is not a vulnerability scanner."),
    ("Product", "Patch checklist", "patches/checklist/", "docs/features/patch-parity.md", "The patch capability checklist."),
    ("Product", "Compliance and audit", "compliance/", "docs/features/09-compliance-governance.md", "Evidence, retention, and the audit chain."),
    ("Product", "Identity and access", "identity/", "docs/features/10-identity-access-administration.md", "Roles, sessions, SSO, and who can do what."),
    ("Product", "Plans and billing", "billing/", "docs/features/14-plans-and-billing.md", "Trial, plans, and what a plan change does."),
    ("Product", "Account and trial", "account/", "docs/features/14-account-lifecycle.md", "The 15-day trial, read-only after expiry, and closing a workspace."),
    ("Product", "Creating a workspace", "signup/", "docs/features/14-self-serve-sign-up.md", "Name and work email, then the code."),
    ("Product", "Notifications", "notifications/", "docs/features/14-notifications.md", "What the console tells a person, and when."),
    ("Product", "Webhooks", "webhooks/", "docs/features/14-webhooks.md", "Outbound events to a system you run."),
    ("Product", "Console", "console/", "docs/features/14-console-ux.md", "How the console is organised."),
    ("Product", "Search and the command palette", "search/", "docs/features/14-console-search-command-palette.md", "Finding a screen, a device, or an incident from the keyboard."),
    ("Product", "Integrations", "integrations/", "docs/features/12-integrations.md", "SIEM in and out, ticketing, EDR, hypervisors, Zabbix, OAuth clients, event streams."),
    ("Product", "Cloud and database connectors", "connectors/", "docs/features/15-cloud-database-connectors.md", "Microsoft 365, Google Drive, Dropbox, Box and PostgreSQL, inspected after the fact."),
    ("Product", "Approvals and workflows", "approvals/", "docs/features/16-approvals-workflows.md", "Staged approvals with SLAs, and workflows with risk levels R0 to R4."),
    ("Product", "Reports and insights", "reports/", "docs/features/17-reports-insights.md", "Executive, operational and custom reports; insights with the arithmetic shown."),
    ("Product", "App control and device groups", "app-control/", "docs/features/18-app-control-device-groups.md", "Which programs may run, per OS; static and dynamic device groups."),
    ("Product", "Servers and infrastructure patching", "servers/", "docs/features/19-servers-infrastructure-patching.md", "Clusters, databases, middleware, microcode, hypervisors and network devices."),
    ("Product", "Containers, Kubernetes and cloud updates", "containers/", "docs/features/20-containers-kubernetes-cloud.md", "Image vulnerabilities, SBOMs, admission control, node maintenance, managed services."),
    ("Product", "Insider risk and self-service", "insider-risk/", "docs/features/21-insider-risk-self-service.md", "Indicators for review, remediation of data at rest, and the employee portal."),
    ("Product", "Privacy controls", "privacy/", "docs/features/22-privacy-controls.md", "Pseudonyms, four-eyes reveal, monitoring exclusions, records of processing."),
    ("Product", "Directory sign-in, JIT and organisation", "identity/directory/", "docs/features/23-identity-directory-org.md", "LDAP, just-in-time access, sign-in history, structure, quotas, branding."),
    ("Product", "Editions", "editions/", "docs/features/25-editions.md", "DLP, Patch & Vulnerability, and Unified."),
    ("Product", "India readiness", "india/", "docs/compliance/INDIA_READINESS.md", "DPDP, CERT-In and RBI obligations: what the product does and where the evidence is."),
    ("Run the product", "Platform and licensing", "platform/", "docs/features/11-platform-deployment.md", "Hosted and private edition, and how a deployment is licensed."),
    ("Run the product", "Production operations", "operations/", "docs/features/13-production-readiness-operations.md", "What has to be true before calling a deployment production."),
    ("Run the product", "Self-hosting", "self-hosting/", "docs/features/24-self-hosting.md", "Helm, the appliance, sizing, upgrades, support bundles, PITR, key managers, regions."),
    ("Run the product", "Helm chart", "deploy/helm/", "docs/deploy/helm.md", "The control plane on your own Kubernetes cluster."),
    ("Run the product", "Appliance", "deploy/appliance/", "docs/deploy/appliance.md", "The control plane on one VM, with backups set up."),
    ("Run the product", "Sizing", "deploy/sizing/", "docs/deploy/SIZING.md", "How big each part should be, by endpoint count."),
    ("Run the product", "Key managers and HSMs", "deploy/keys/", "docs/deploy/HSM.md", "Vault, AWS KMS, Azure Key Vault and Google Cloud KMS."),
    ("Run the product", "Regions", "deploy/regions/", "docs/deploy/regions.md", "Sending devices to their region's store and relays."),
    ("Run the product", "Air-gapped deployments", "deploy/airgap/", "docs/deploy/airgap.md", "Offline content bundles and licence renewal for networks with no internet."),
    ("Run the product", "Air-gapped install", "deploy/airgap/install/", "deploy/airgap/INSTALL.md", "Installing from the offline bundle on a disconnected host."),
    ("Run the product", "Mass deployment", "deploy/", "docs/deploy/README.md", "Put the agent on many machines with the tools you already run."),
    ("Run the product", "Intune", "deploy/intune/", "docs/deploy/intune.md", "Windows, through Microsoft Intune."),
    ("Run the product", "Group Policy and SCCM", "deploy/gpo/", "docs/deploy/gpo-sccm.md", "Windows, through Group Policy or Configuration Manager."),
    ("Run the product", "Linux", "deploy/linux/", "docs/deploy/linux.md", "deb, rpm, and a configuration tool you already run."),
    ("Run the product", "Ansible", "deploy/ansible/", "deploy/ansible/README.md", "The Linux agent with the Ansible role and playbook."),
    ("Run the product", "Jamf", "deploy/jamf/", "docs/deploy/jamf.md", "macOS, through Jamf Pro."),
    ("Run the product", "Browser extension", "deploy/browser/", "docs/deploy/browser-extension.md", "The extension, on top of any of the agent guides."),
    ("Run the product", "Outlook add-in", "deploy/outlook/", "docs/deploy/outlook-addin.md", "The Outlook add-in."),
    ("Run the product", "Google sign-in", "deploy/google/", "docs/deploy/google-signin.md", "When the shared Google button is available."),
    ("Run the product", "Remote connect", "deploy/remote/", "docs/deploy/remote-connect.md", "The per-user helper and the TURN relay."),
    ("Run the product", "Proxies and PAC files", "deploy/proxy/", "docs/deploy/proxy.md", "Agents behind a fixed proxy, a PAC file or WPAD."),
    ("Run the product", "Golden images and VDI", "deploy/vdi/", "docs/deploy/golden-images-vdi.md", "One device per machine, for clones and VDI pools."),
    ("Run the product", "Finding unmanaged machines", "deploy/unmanaged/", "docs/deploy/unmanaged-discovery.md", "Machines without the agent, from every source."),
    ("Run the product", "Antivirus exclusions", "deploy/av-exclusions/", "docs/AV_EXCLUSIONS.md", "Exclusion lists per OS for Defender, CrowdStrike, SentinelOne and others."),
    ("Run the product", "Sentinel", "deploy/sentinel/", "docs/deploy/sentinel.md", "Forwarding to Microsoft Sentinel."),
    ("Run the product", "Installer signing", "deploy/signing/", "docs/deploy/installer-signing.md", "What is signed today, and what is not."),
    ("Run the product", "What is not built", "not-built/", "web/site/docs-src/not-built.md", "The absences a plan should not assume."),
    ("DSS Patcher (offline)", "Overview", "dss-patcher/", "web/site/docs-src/dss-patcher/overview.md", "Patch management for networks with no internet: the three programs, the layouts, where to start."),
    ("DSS Patcher (offline)", "Getting updates", "dss-patcher/acquisition/", "web/site/docs-src/dss-patcher/acquisition.md", "What the downloader fetches, how it checks it, retry limits, signed bundles."),
    ("DSS Patcher (offline)", "Server and deployments", "dss-patcher/server/", "web/site/docs-src/dss-patcher/server.md", "Quarantine, approval, staged rollouts, install safety, rollback."),
    ("DSS Patcher (offline)", "Endpoints and the agent", "dss-patcher/endpoints/", "web/site/docs-src/dss-patcher/endpoints.md", "Enrolling PCs (double-click setup or one line), inventory, how the agent installs."),
    ("DSS Patcher (offline)", "Verification, end to end", "dss-patcher/verification/", "web/site/docs-src/dss-patcher/verification.md", "Every check an update passes, from the vendor to the PC's inventory."),
    ("DSS Patcher (offline)", "Upgrading DSS Patcher", "dss-patcher/upgrades/", "web/site/docs-src/dss-patcher/upgrades.md", "Console upgrades with checks before and after; clocks and certificates that fix themselves."),
    ("DSS Patcher (offline)", "Antivirus and code signing", "dss-patcher/antivirus/", "web/site/docs-src/dss-patcher/antivirus.md", "Why antivirus flags the agent, what to do, and the three ways to sign it."),
    ("DSS Patcher (offline)", "Security, audit and compliance", "dss-patcher/security/", "web/site/docs-src/dss-patcher/security.md", "Roles, sign-in, the audit chain, reports and alerts."),
    ("DSS Patcher (offline)", "Running the server", "dss-patcher/operations/", "web/site/docs-src/dss-patcher/operations.md", "Install, certificates, backups, monitoring, the console."),
    ("DSS Patcher (offline)", "Release history", "dss-patcher/releases/", "web/site/docs-src/dss-patcher/releases.md", "What changed in each release from 0.10.15 to 0.10.27."),
    ("DSS Patcher (offline)", "What is not built", "dss-patcher/not-built/", "web/site/docs-src/dss-patcher/not-built.md", "What DSS Patcher does not do yet, or has not yet run for real."),
    ("Reference", "The agent", "agent/", "docs/AGENT.md", "What the endpoint agent runs, per OS, and what is verified."),
    ("Reference", "Agent protocol", "agent/protocol/", "docs/AGENT_PROTOCOL.md", "The agent's wire contract: enrolment, events, commands, the ops document."),
    ("Reference", "Policy model", "reference/policy-model/", "docs/POLICY_MODEL.md", "The policy schema, evaluation order and conflict resolution."),
    ("Reference", "Detection", "reference/detection/", "docs/DETECTION.md", "How sensitive data is found and scored, and the accuracy gates."),
    ("Reference", "Kernel enforcement components", "reference/enforcement-shims/", "docs/ENFORCEMENT_SHIMS.md", "The Windows minifilter and macOS extension: built in CI, awaiting signing."),
    ("Reference", "Linux enforcement", "reference/enforcement-linux/", "docs/ENFORCEMENT_LINUX.md", "How the Linux agent blocks through fanotify."),
    ("Reference", "Service levels", "reference/slo/", "docs/SLO.md", "Availability, RPO, RTO, policy propagation and support response targets."),
    ("Reference", "Support", "reference/support/", "docs/SUPPORT.md", "How to get help, and support tiers."),
    ("Reference", "Reporting a vulnerability", "reference/security/", "SECURITY.md", "The disclosure process and response times."),
    ("Support", "Runbooks", "support/", "docs/runbooks/README.md", "Every runbook, by symptom and task."),
    ("Support", "Sign-in and the code email", "support/sign-in/", "docs/runbooks/sign-in-broken.md", "People cannot get into the console."),
    ("Support", "A device stopped reporting", "support/agent/", "docs/runbooks/agent-not-reporting.md", "An enrolled device has gone quiet."),
    ("Support", "A rollout is not moving", "support/rollout/", "docs/runbooks/bundle-stuck-in-rollout.md", "A policy bundle is not reaching devices."),
    ("Support", "SIEM forwarding", "support/siem/", "docs/runbooks/siem-failing.md", "Events are not arriving at the SIEM."),
    ("Support", "Backup and restore", "support/backup/", "docs/runbooks/backup-restore.md", "Take a backup, and put a workspace back."),
    ("Support", "Disaster recovery", "support/disaster-recovery/", "docs/runbooks/disaster-recovery.md", "When the control plane itself is down."),
    ("Support", "Point-in-time recovery", "support/pitr/", "docs/runbooks/pitr.md", "Restore the database to a moment, from WAL archives."),
    ("Support", "Upgrade and roll back", "support/upgrade/", "docs/runbooks/upgrade.md", "Upgrading a self-hosted deployment, with a backup first."),
    ("Support", "Release approval", "support/release-approval/", "docs/runbooks/release-approval.md", "Two-person release and deploy approval."),
    ("Support", "Restore drill", "support/restore/", "docs/runbooks/restore-drill.md", "Prove a backup can be restored."),
    ("Support", "DR drill", "support/drill/", "docs/runbooks/dr-drill.md", "The disaster-recovery drill."),
    ("Support", "Break glass", "support/break-glass/", "docs/runbooks/break-glass.md", "Temporary extra permission for someone already signed in."),
    ("Support", "Patch key rotation", "support/patch-keys/", "docs/runbooks/patch-key-rotation.md", "Rotate the key that signs patch bundles."),
    ("Support", "Platform operator", "support/platform-operator/", "docs/runbooks/platform-operator.md", "How a platform operator signs in."),
    ("Support", "Audit chain rollback", "support/audit-rollback/", "docs/runbooks/rollback-past-audit-v2.md", "Rolling back past the audit v2 migration."),
    ("Support", "Agent listener", "support/agent-listener/", "docs/runbooks/agent-listener-temps.md", "The agent listener and its health."),
]

URLS = {}
for _g, _t, path, source, _d in PAGES:
    if source:
        URLS[source] = "/docs/" + path


def slug(text):
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s or "section"


def resolve_href(source, href):
    href = href.strip()
    if href.startswith(("http://", "https://", "mailto:")):
        return href
    if href.startswith("/docs/"):
        return href
    if href.startswith("#"):
        return href
    path, _, frag = href.partition("#")
    if not path:
        return "#" + frag
    base = str(Path(source).parent).replace("\\", "/")
    target = str(Path(base, path)).replace("\\", "/")
    while "/./" in target:
        target = target.replace("/./", "/")
    parts = []
    for part in target.split("/"):
        if part == "..":
            if parts:
                parts.pop()
        elif part and part != ".":
            parts.append(part)
    target = "/".join(parts)
    url = URLS.get(target)
    if not url:
        return None
    return url + ("#" + frag if frag else "")


def inline(source, text):
    out = []
    i = 0
    pattern = re.compile(
        r"\[([^\]]+)\]\(([^)]+)\)|`([^`]+)`|\*\*([^*]+)\*\*|\*([^*]+)\*"
    )
    for m in pattern.finditer(text):
        out.append(html.escape(text[i : m.start()]))
        if m.group(1) is not None:
            label, href = m.group(1), m.group(2)
            dest = resolve_href(source, href)
            if dest:
                out.append(f'<a href="{html.escape(dest, quote=True)}">{inline(source, label)}</a>')
            else:
                out.append(inline(source, label))
        elif m.group(3) is not None:
            out.append(f"<code>{html.escape(m.group(3))}</code>")
        elif m.group(4) is not None:
            out.append(f"<strong>{inline(source, m.group(4))}</strong>")
        else:
            out.append(f"<em>{inline(source, m.group(5))}</em>")
        i = m.end()
    out.append(html.escape(text[i:]))
    rendered = "".join(out)
    rendered = rendered.replace("[x]", '<span class="tag ok">Shipped</span>')
    rendered = rendered.replace("[~]", '<span class="tag part">Partial</span>')
    rendered = rendered.replace("[ ]", '<span class="tag no">Not built</span>')
    return rendered


def render_markdown(source, text):
    lines = text.replace("\r\n", "\n").split("\n")
    blocks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            blocks.append(("code", "\n".join(buf)))
            continue
        if not line.strip():
            i += 1
            continue
        if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|\s*-+", lines[i + 1]):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            blocks.append(("table", rows))
            continue
        if line.startswith("#"):
            blocks.append(("h", line))
            i += 1
            continue
        if re.match(r"^(\s*)([-*]|\d+\.)\s+", line):
            buf = []
            while i < len(lines) and (
                re.match(r"^(\s*)([-*]|\d+\.)\s+", lines[i]) or (lines[i].startswith("  ") and lines[i].strip())
            ):
                buf.append(lines[i])
                i += 1
            blocks.append(("list", buf))
            continue
        if line.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].startswith(">"):
                buf.append(line_quote(lines[i]))
                i += 1
            blocks.append(("quote", " ".join(buf)))
            continue
        buf = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "|", ">", "```")) and not re.match(
            r"^(\s*)([-*]|\d+\.)\s+", lines[i]
        ):
            buf.append(lines[i])
            i += 1
        blocks.append(("p", " ".join(x.strip() for x in buf)))
    return blocks_to_html(source, blocks)


def line_quote(line):
    return re.sub(r"^>\s?", "", line).strip()


def blocks_to_html(source, blocks):
    parts = []
    seen = {}
    title = ""
    lede = ""
    for kind, data in blocks:
        if kind == "h":
            level = len(data) - len(data.lstrip("#"))
            level = min(max(level, 1), 3)
            text = data[level:].strip()
            if level == 1 and not title:
                title = text
                parts.append(f"<h1>{inline(source, text)}</h1>")
                continue
            base = slug(re.sub(r"[`*\[\]]", "", text))
            n = seen.get(base, 0) + 1
            seen[base] = n
            hid = base if n == 1 else f"{base}-{n}"
            parts.append(f'<h{level} id="{hid}">{inline(source, text)}</h{level}>')
        elif kind == "p":
            html_p = f"<p>{inline(source, data)}</p>"
            if title and not lede and "<h2" not in "".join(parts):
                lede = data
                html_p = f'<p class="lede">{inline(source, data)}</p>'
            parts.append(html_p)
        elif kind == "code":
            parts.append(f"<pre><code>{html.escape(data)}</code></pre>")
        elif kind == "quote":
            parts.append(f"<blockquote><p>{inline(source, data)}</p></blockquote>")
        elif kind == "table":
            parts.append(table_html(source, data))
        elif kind == "list":
            parts.append(list_html(source, data))
    return title, lede, "\n".join(parts)


def table_html(source, rows):
    def cells(row):
        body = row.strip().strip("|")
        return [c.strip() for c in body.split("|")]

    head = cells(rows[0])
    body_rows = [cells(r) for r in rows[2:]]
    out = ["<div class=\"table-wrap\"><table><thead><tr>"]
    out.extend(f"<th>{inline(source, c)}</th>" for c in head)
    out.append("</tr></thead><tbody>")
    for row in body_rows:
        out.append("<tr>")
        out.extend(f"<td>{inline(source, c)}</td>" for c in row)
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def list_html(source, lines):
    # One level of nesting, which is what these docs use.
    out = []
    mode = None
    sub = None

    def open_list(ordered):
        nonlocal mode
        mode = "ol" if ordered else "ul"
        out.append(f"<{mode}>")

    def close_sub():
        nonlocal sub
        if sub:
            out.append(f"</{sub}></li>")
            sub = None

    for line in lines:
        m = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", line)
        if not m:
            if sub and out:
                out[-1] = out[-1][:-5] + " " + inline(source, line.strip()) + "</li>"
            continue
        indent, marker, text = len(m.group(1)), m.group(2), m.group(3)
        ordered = marker[:1].isdigit()
        if indent >= 2:
            if not sub:
                sub = "ol" if ordered else "ul"
                if out and out[-1].endswith("</li>"):
                    out[-1] = out[-1][:-5]
                out.append(f"<{sub}>")
            out.append(f"<li>{inline(source, text)}</li>")
            continue
        close_sub()
        if mode is None:
            open_list(ordered)
        elif (mode == "ol") != ordered:
            out.append(f"</{mode}>")
            open_list(ordered)
        out.append(f"<li>{inline(source, text)}</li>")
    close_sub()
    if mode:
        out.append(f"</{mode}>")
    return "".join(out)


def page_html(title, description, path, article):
    canonical = ORIGIN + "/docs/" + path
    desc = re.sub(r"\s+", " ", description).strip()
    if len(desc) > 160:
        desc = desc[:157].rstrip() + "..."
    return f"""<!doctype html>
<html lang="en-IN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} | Dataspace One Docs</title>
<meta name="description" content="{html.escape(desc)}">
<link rel="canonical" href="{canonical}">
<link rel="icon" href="/site-assets/img/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site-assets/docs.css">
</head>
<body class="docs">
<div id="docs-app"><main><article>
{article}
</article></main></div>
<script src="/site-assets/docs.js"></script>
</body>
</html>
"""


def overview_article():
    parts = [
        "<h1>Dataspace One documentation</h1>",
        '<p class="lede">Endpoint data-loss prevention and patch management on one agent and one console. These pages are the product guide, every feature area, every deployment guide, and every support procedure.</p>',
        "<p>Release <strong>2026.12.2</strong> (10 December 2026). A status mark on a section means:</p>",
        "<ul>",
        '<li><span class="tag ok">Shipped</span> You can use it end to end in the console.</li>',
        '<li><span class="tag part">Partial</span> Part of it works. The page says which part does not.</li>',
        '<li><span class="tag no">Not built</span> Named so nobody treats it as available. The list is on <a href="/docs/not-built/">What is not built</a>.</li>',
        "</ul>",
        '<h2 id="how-the-product-is-shaped">How the product is shaped</h2>',
        "<p>Detection, classification, and the policy decision happen on the endpoint, against a policy bundle cached on the device. The control plane hands out policy and collects what happened. It is not in the path of allowing or denying a copy. File contents do not have to leave the network for a decision. If the agent loses contact, it keeps enforcing the bundle it already has.</p>",
        "<p>Two ways to run it: the multi-tenant hosted service, or a private edition inside your own network, including with no internet. The same containers are both.</p>",
        "<p>What blocks depends on the operating system. The browser, AI prompts, email, the clipboard, print and git push are enforced on Windows, macOS and Linux. Linux also blocks USB, network-share, Bluetooth, messaging-app, file-transfer and program launches. On Windows and macOS those channels are recorded, not stopped, until the kernel components (built in CI) are signed by Microsoft and Apple. The <a href=\"/docs/support-matrix/\">support matrix</a> has every cell.</p>",
        '<h2 id="where-to-start">Where to start</h2>',
        "<ol>",
        '<li><a href="/docs/sign-in/">Sign in or create a workspace</a>. The create form asks for your name and a work email. The first workspace is a 15-day Team trial with its data in India.</li>',
        '<li><a href="/docs/get-started/">Get started</a>. Enrol one laptop, publish a starter bundle in monitor mode, watch the first events, invite the team.</li>',
        '<li>Read the <a href="/docs/guide/">user guide</a> for the job you are doing, then the product page for the area you are turning on. Each console section has a help page under Console help.</li>',
        "<li>If something is down, open the matching article under Support. Those articles are written from the code. They have not all been exercised in a live incident, and each one says so.</li>",
        '<li>Patching a network with no internet at all, such as a bank\'s isolated zone? That is <a href="/docs/dss-patcher/">DSS Patcher</a>, with its own section below.</li>',
        "</ol>",
    ]
    current = None
    for group, title, path, _source, desc in PAGES:
        if path == "":
            continue
        if group != current:
            if current:
                parts.append("</ul>")
            current = group
            parts.append(f'<h2 id="{slug(group)}">{html.escape(group)}</h2>')
            parts.append("<ul>")
        parts.append(
            f'<li><a href="/docs/{path}">{html.escape(title)}</a>. {html.escape(desc)}</li>'
        )
    parts.append("</ul>")
    return "Overview", "What the product is, and every page on this site.", "\n".join(parts)


def write_nav(index):
    groups = []
    for group, title, path, _source, _desc in PAGES:
        if not groups or groups[-1]["group"] != group:
            groups.append({"group": group, "items": []})
        groups[-1]["items"].append([title, "/docs/" + path])
    js = (SITE / "site-assets" / "docs.js").read_text()
    payload = json.dumps(groups, ensure_ascii=False, indent=2)
    js2, n = re.subn(
        r"var NAV = \[[\s\S]*?\];",
        "var NAV = " + payload + ";",
        js,
        count=1,
    )
    if n != 1:
        raise SystemExit("docs.js NAV block not found")
    (SITE / "site-assets" / "docs.js").write_text(js2)
    (SITE / "site-assets" / "docs-index.json").write_text(json.dumps(index, ensure_ascii=False))


def write_sitemap():
    path = SITE / "sitemap.xml"
    text = path.read_text()
    text = re.sub(r"\n  <url><loc>https://one\.dataspacesecurity\.com/docs/[^<]*</loc>.*?</url>", "", text)
    block = []
    for _g, _t, p, _s, _d in PAGES:
        loc = ORIGIN + "/docs/" + p
        block.append(
            f'  <url><loc>{loc}</loc><changefreq>monthly</changefreq><priority>{"0.8" if p == "" else "0.6"}</priority></url>'
        )
    text = text.replace("</urlset>", "\n".join(block) + "\n</urlset>")
    path.write_text(text)


def write_llms():
    """Keep web/site/llms.txt's docs list in step with PAGES."""
    path = SITE / "llms.txt"
    text = path.read_text()
    start, end = "<!-- docs:start -->", "<!-- docs:end -->"
    lines = [start]
    for group, title, p, _s, desc in PAGES:
        if p == "":
            continue
        lines.append(f"- [{title}]({ORIGIN}/docs/{p}) ({group}): {desc}")
    lines.append(end)
    block = "\n".join(lines)
    if start in text and end in text:
        text = text[: text.index(start)] + block + text[text.index(end) + len(end) :]
    else:
        text = text.replace("## Contact", "## Docs\n\n" + block + "\n\n## Contact", 1)
    path.write_text(text)


def plain(text):
    text = re.sub(r"[#>*`|_\[\]]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def main():
    index = []
    written = set()
    for group, title, path, source, desc in PAGES:
        if source is None:
            page_title, lede, article = overview_article()
        else:
            raw = (ROOT / source).read_text()
            page_title, lede, article = render_markdown(source, raw)
            if not page_title:
                page_title = title
        target = DOCS / path / "index.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(page_html(page_title, lede or desc, path, article))
        written.add(target.resolve())
        index.append(
            {
                "title": page_title,
                "href": "/docs/" + path,
                "group": group,
                "text": plain(lede or desc),
            }
        )
    write_nav(index)
    write_sitemap()
    write_llms()
    # Drop a page we no longer publish, if a previous run left one behind.
    for old in DOCS.rglob("index.html"):
        if old.resolve() not in written:
            old.unlink()
    print(f"wrote {len(index)} docs pages")


if __name__ == "__main__":
    main()
