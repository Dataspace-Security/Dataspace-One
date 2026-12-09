import { describe, expect, it } from "vitest";
import type { AuditEntry } from "./api";
import {
  auditTarget,
  actionCategory,
  actionParts,
  actionSentence,
  actionsWorded,
  auditTargetText,
  detailLine,
  lowerFirst,
} from "./auditWords";
import { fullTime } from "./format";

const e = (action: string, over: Partial<AuditEntry> = {}): AuditEntry => ({
  seq: 1,
  occurred_at: "2026-11-28T10:00:00Z",
  action,
  row_hash: "h",
  ...over,
});

describe("actionSentence", () => {
  it("names the device of a remote session request in bold", () => {
    const parts = actionParts(
      e("remote.session.request", { detail: { hostname: "ACME-BLR-005" } }),
    );
    expect(parts).toEqual([
      "Requested a remote session",
      " on ",
      { b: "ACME-BLR-005" },
    ]);
  });
  it("says what a retention change changed, from the recorded from/to", () => {
    expect(
      actionSentence(
        e("retention.configure", {
          detail: {
            event_days: { from: 180, to: 400 },
            evidence_days: { from: 90, to: 90 },
          },
        }),
      ),
    ).toBe("Changed retention: event 180 → 400 days");
    expect(
      actionSentence(e("retention.configure", { detail: { event_days: 400 } })),
    ).toBe("Changed the retention windows");
  });
  it("names the capability switched", () => {
    expect(
      actionSentence(e("capability.enable", { target_id: "remote_connect" })),
    ).toBe("Turned on Remote connect");
  });
  it("tells the consent outcomes apart", () => {
    expect(
      actionSentence(
        e("remote.session.consent", {
          detail: { outcome: "denied", local_user: "vikram.p" },
        }),
      ),
    ).toBe("vikram.p declined a remote session");
  });
  it("falls back to the key's own words for an action it does not name", () => {
    expect(actionSentence(e("notification_route.delete"))).toBe(
      "Deleted notification route",
    );
    expect(actionSentence(e("deployment.auto_paused"))).toBe(
      "Deployment · auto paused",
    );
    expect(actionSentence(e("log"))).toBe("Log");
  });
  it("lowers the first word to follow a name, but not a bold name", () => {
    expect(lowerFirst(["Turned on ", { b: "X" }])).toEqual([
      "turned on ",
      { b: "X" },
    ]);
    expect(lowerFirst([{ b: "asha" }, " accepted"])).toEqual([
      { b: "asha" },
      " accepted",
    ]);
  });
  it("groups by the key's first part", () => {
    expect(actionCategory("remote.session.request")).toBe("remote");
  });
});

describe("gaps-p8: the remaining keys read as sentences (A1)", () => {
  const e = (
    action: string,
    detail?: Record<string, unknown>,
    extra: Partial<AuditEntry> = {},
  ): AuditEntry => ({
    seq: 1,
    occurred_at: "",
    action,
    row_hash: "",
    detail,
    ...extra,
  });
  it("names the ten keys that fell back to key words", () => {
    expect(actionSentence(e("device.pin_ring", { ring: "pilot" }))).toBe(
      "Pinned a device to the pilot ring",
    );
    // Detect live test N3: the row records the ring's number.
    expect(actionSentence(e("device.pin_ring", { ring: 0 }))).toBe(
      "Pinned a device to the pilot ring",
    );
    expect(actionSentence(e("device.pin_ring", { ring: 3 }))).toBe(
      "Pinned a device to the broad ring",
    );
    // N2: the Requests settings change reads as a sentence.
    expect(actionSentence(e("approval.settings", { from: {}, to: {} }))).toBe(
      "Changed the request settings",
    );
    expect(actionSentence(e("device.query"))).toBe(
      "Asked a device for its live status",
    );
    expect(actionSentence(e("device_control.reorder"))).toBe(
      "Reordered the device control rules",
    );
    expect(actionSentence(e("patch.rule_created"))).toBe(
      "Created a patch rule",
    );
    expect(actionSentence(e("patch.rule_updated", { name: "Chrome" }))).toBe(
      "Changed patch rule Chrome",
    );
    expect(actionSentence(e("patch.rule_deleted"))).toBe(
      "Deleted a patch rule",
    );
    expect(actionSentence(e("incident.resolve"))).toBe("Resolved an incident");
    expect(actionSentence(e("incident.breach_notification_draft"))).toBe(
      "Drafted a breach notification for an incident",
    );
    expect(actionSentence(e("mail_addin.token_issue"))).toBe(
      "Issued the Outlook add-in token",
    );
    expect(actionSentence(e("mail_addin.token_revoke"))).toBe(
      "Revoked the Outlook add-in token",
    );
    expect(actionSentence(e("rollout.ring_skipped"))).toBe(
      "Skipped a ring in a rollout",
    );
  });
  it("keeps acronyms upper case", () => {
    expect(actionSentence(e("api_key.create"))).toBe("Created API key");
    expect(actionSentence(e("rbac.role.update"))).toBe("Changed RBAC role");
    expect(actionSentence(e("scim.group.create"))).toBe("Created SCIM group");
    expect(actionSentence(e("siem.delete"))).toBe("Deleted SIEM");
  });
  it("finds the verb at the end of an underscored last part", () => {
    expect(actionSentence(e("report.pack_created"))).toBe(
      "Created report pack",
    );
  });
  it("reads the remote extras and the rotation scope", () => {
    expect(
      actionSentence(
        e("remote.session.paste", { hostname: "ACME-BLR-005", chars: 38 }),
      ),
    ).toBe("Pasted text to ACME-BLR-005 (38 characters)");
    expect(
      actionSentence(
        e("remote.session.secure_attention", { hostname: "ACME-BLR-005" }),
      ),
    ).toBe("Sent Ctrl+Alt+Del to ACME-BLR-005");
    expect(
      actionSentence(e("remote.session.note", { hostname: "ACME-BLR-005" })),
    ).toBe("Added a note to the remote session on ACME-BLR-005");
    expect(actionSentence(e("agent.secrets.rotate", { scope: "codes" }))).toBe(
      "Rotated the uninstall codes",
    );
    expect(
      actionSentence(e("agent.secrets.rotate", { scope: "certificates" })),
    ).toBe("Rotated the device certificates");
    expect(
      actionSentence(
        e(
          "compliance.owner_set",
          { ref: "RBI-2" },
          { after: { owner: "a@b.in" } },
        ),
      ),
    ).toBe("Made a@b.in the owner of RBI-2");
  });
  it("writes a human sub-line instead of a key=value dump", () => {
    expect(
      detailLine(
        e("policy.enable", { enabled: false, version: 3, policy_id: "x" }),
      ),
    ).toBe("Enabled: no · Version: 3");
    expect(
      detailLine(
        e("remote.session.request", {
          reason: "Excel crashes",
          capabilities: ["view", "control"],
          step_up: { f: 1 },
        }),
      ),
    ).toBe("“Excel crashes” · Capabilities: view, control");
    expect(
      detailLine(
        e("retention.configure", { event_days: { from: 180, to: 400 } }),
      ),
    ).toBe("Event days: 180 → 400");
    expect(detailLine(e("x.y"))).toBe("");
  });
});

describe("actionsWorded (AUD-1)", () => {
  it("finds the actions whose sentence holds the search, case-insensitively", () => {
    expect(
      actionsWorded("removed mfa", ["mfa.totp_remove", "policy.create"]),
    ).toEqual(["mfa.totp_remove"]);
    expect(actionsWorded("Uploaded outside evidence")).toContain(
      "compliance.evidence_upload",
    );
    // A sentence that depends on the detail is tried both ways.
    expect(actionsWorded("Turned off tamper")).toContain(
      "agent.tamper_protection",
    );
  });
  it("sends nothing for a search too short to narrow anything, or with no match", () => {
    expect(actionsWorded("re", ["mfa.totp_remove"])).toEqual([]);
    expect(actionsWorded("ACME-MUM-004", ["device.query"])).toEqual([]);
  });
});

describe("AUD-2: names, times and targets", () => {
  const uid = "01a21243-ca57-7000-8000-000000000001";
  const iid = "01a21243-cb20-7000-8000-000000000002";
  const entry = (over: Partial<AuditEntry>): AuditEntry => ({
    seq: 1,
    occurred_at: "2026-11-28T10:00:00Z",
    action: "incident.assign",
    row_hash: "h",
    ...over,
  });
  it("writes a resolved id as its name and a recorded time in the console's format", () => {
    const at = "2026-11-30T10:31:28.69408009+05:30";
    const line = detailLine(
      entry({ detail: { assigned_to: uid, expires_at: at } }),
      3,
      { [uid]: "meera@acme.in" },
    );
    expect(line).toBe(
      `Assigned to: meera@acme.in · Expires at: ${fullTime(at)}`,
    );
    expect(line).not.toContain("2026-11-30T");
  });
  it("names a target by kind and by what the page resolved", () => {
    expect(
      auditTargetText(entry({ target_type: "incident", target_id: iid }), {
        [iid]: "INC-0006",
      }),
    ).toBe("incident · INC-0006");
    expect(
      auditTargetText(entry({ target_type: "user", target_id: uid }), {
        [uid]: "meera@acme.in",
      }),
    ).toBe("member · meera@acme.in");
    // Unresolved: the id, as before.
    expect(
      auditTargetText(entry({ target_type: "incident", target_id: iid })),
    ).toBe(`incident · ${iid}`);
    expect(
      auditTargetText(
        entry({ target_type: "siem_destination", target_id: "x" }),
      ),
    ).toBe("SIEM destination · x");
    expect(auditTargetText(entry({}))).toBeUndefined();
  });
  it("words the actions that used to fall back to their codes", () => {
    expect(actionSentence(entry({ action: "mfa.verify" }))).toBe(
      "Passed a two-step sign-in check",
    );
    expect(actionSentence(entry({ action: "break_glass.review" }))).toBe(
      "Reviewed a use of emergency access",
    );
    expect(
      actionSentence(
        entry({ action: "report_schedule.run", detail: { name: "Quarterly" } }),
      ),
    ).toContain("Quarterly");
  });
});

describe("live-test fixes", () => {
  const base = { seq: 1, occurred_at: "2026-12-09T10:00:00Z", row_hash: "h" };
  it("names the export's real format", () => {
    expect(
      actionSentence({
        ...base,
        action: "audit.export",
        detail: { format: "pdf" },
      } as AuditEntry),
    ).toContain("as PDF");
    expect(
      actionSentence({
        ...base,
        action: "audit.export",
        detail: {},
      } as AuditEntry),
    ).toContain("as CSV");
  });
  it("links an enrollment token to the token list, not a device page", () => {
    const t = auditTarget({
      ...base,
      action: "enrollment_token.create",
      target_type: "device",
      target_id: "01a20459-3cca-7acd-8456-c9380c59ad5d",
      detail: { label: "Pilot laptops" },
    } as AuditEntry);
    expect(t?.noun).toBe("enrollment token");
    expect(t?.name).toBe("Pilot laptops");
    expect(t?.to).toBe("/devices/add#enrollment-tokens");
  });
});
