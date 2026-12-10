import { useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { ConfirmButton, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api, type SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import {
  ORG_KINDS,
  platformApi,
  type OrgAssignment,
  type OrgKind,
  type OrgUnit,
} from "../lib/platformGaps";

/**
 * Settings › Organisation structure (PRD 15): business units, departments
 * and locations, and which devices sit in each. The device and incident
 * lists filter by them. A department the directory names (SCIM, LDAP
 * sign-in) appears here by itself, marked "from the directory".
 */
export function OrgStructure({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const canEdit = session.role === "owner" || session.role === "admin";
  const units = useAsync(() => platformApi.orgUnits(), [], {
    onUnauthenticated,
  });
  const devices = useAsync(
    () => (canEdit ? api.devices() : Promise.resolve([])),
    [canEdit],
    {
      onUnauthenticated,
    },
  );
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  const [draft, setDraft] = useState<
    Record<OrgKind, { name: string; code: string; parent: string }>
  >({
    business_unit: { name: "", code: "", parent: "" },
    department: { name: "", code: "", parent: "" },
    location: { name: "", code: "", parent: "" },
  });
  const [picked, setPicked] = useState<string[]>([]);
  const [target, setTarget] = useState<OrgAssignment>({});

  const all = units.data?.units ?? [];
  const byKind = (k: OrgKind) => all.filter((u) => u.kind === k);
  const nameOf = (id?: string | null) =>
    all.find((u) => u.id === id)?.name ?? "";

  const run = async (fn: () => Promise<string>) => {
    setMessage(undefined);
    try {
      setMessage({ tone: "success", text: await fn() });
      units.reload();
      devices.reload();
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "That did not work",
      });
    }
  };

  const add = (k: OrgKind) =>
    void run(async () => {
      const d = draft[k];
      const u = await platformApi.createOrgUnit({
        kind: k,
        name: d.name.trim(),
        code: d.code.trim(),
        ...(k === "department" && d.parent ? { parent_id: d.parent } : {}),
      });
      setDraft({ ...draft, [k]: { name: "", code: "", parent: "" } });
      return `Added ${u.name}.`;
    });

  const remove = (u: OrgUnit) =>
    void run(async () => {
      await platformApi.deleteOrgUnit(u.id);
      return `Removed ${u.name}. Its devices and people are now unassigned.`;
    });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Organisation structure"
        description="Business units, departments and locations. Assign devices to them, then filter the device and incident lists by them."
      />
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {units.error ? <Notice>{units.error}</Notice> : null}
      <div className="grid gap-4 lg:grid-cols-3">
        {ORG_KINDS.map((k) => (
          <section
            key={k.kind}
            aria-labelledby={`org-${k.kind}`}
            className="rounded-lg border border-border bg-card p-4"
          >
            <h2 id={`org-${k.kind}`} className="text-[15px] font-semibold">
              {k.plural}
            </h2>
            <ul className="mt-2 space-y-1 text-sm">
              {byKind(k.kind).length === 0 ? (
                <li className="text-muted-foreground">None yet.</li>
              ) : (
                byKind(k.kind).map((u) => (
                  <li
                    key={u.id}
                    className="flex items-center justify-between gap-2"
                  >
                    <span>
                      {u.name}
                      {u.code ? (
                        <span className="text-muted-foreground">
                          {" "}
                          ({u.code})
                        </span>
                      ) : null}
                      {u.parent_id ? (
                        <span className="text-muted-foreground">
                          {" "}
                          · in {nameOf(u.parent_id)}
                        </span>
                      ) : null}
                      {u.source === "directory" ? (
                        <span className="text-muted-foreground">
                          {" "}
                          · from the directory
                        </span>
                      ) : null}
                      <span className="text-muted-foreground">
                        {" "}
                        · {u.devices} devices, {u.people} people
                      </span>
                    </span>
                    {canEdit ? (
                      <ConfirmButton
                        label="Remove"
                        armedLabel="Confirm remove"
                        ariaLabel={`Remove ${u.name}`}
                        danger
                        onConfirm={() => remove(u)}
                      />
                    ) : null}
                  </li>
                ))
              )}
            </ul>
            {canEdit ? (
              <div className="mt-3 flex flex-col gap-2">
                <Input
                  aria-label={`New ${k.label.toLowerCase()} name`}
                  placeholder="Name"
                  value={draft[k.kind].name}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      [k.kind]: { ...draft[k.kind], name: e.target.value },
                    })
                  }
                />
                <Input
                  aria-label={`New ${k.label.toLowerCase()} code`}
                  placeholder="Code (optional)"
                  value={draft[k.kind].code}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      [k.kind]: { ...draft[k.kind], code: e.target.value },
                    })
                  }
                />
                {k.kind === "department" &&
                byKind("business_unit").length > 0 ? (
                  <Select
                    value={draft.department.parent || "__none__"}
                    onValueChange={(v) =>
                      setDraft({
                        ...draft,
                        department: {
                          ...draft.department,
                          parent: v === "__none__" ? "" : v,
                        },
                      })
                    }
                  >
                    <SelectTrigger aria-label="In business unit" size="sm">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__none__">No business unit</SelectItem>
                      {byKind("business_unit").map((b) => (
                        <SelectItem key={b.id} value={b.id}>
                          {b.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : null}
                <Button
                  size="sm"
                  disabled={!draft[k.kind].name.trim()}
                  onClick={() => add(k.kind)}
                >
                  Add {k.label.toLowerCase()}
                </Button>
              </div>
            ) : null}
          </section>
        ))}
      </div>

      {canEdit && all.length > 0 ? (
        <section
          aria-labelledby="org-assign"
          className="rounded-lg border border-border bg-card p-4"
        >
          <h2 id="org-assign" className="text-[15px] font-semibold">
            Assign devices
          </h2>
          <div className="mt-2 flex flex-wrap gap-2">
            {ORG_KINDS.map((k) => (
              <Select
                key={k.kind}
                value={target[k.param] ?? "__none__"}
                onValueChange={(v) =>
                  setTarget({
                    ...target,
                    [k.param]: v === "__none__" ? null : v,
                  })
                }
              >
                <SelectTrigger
                  aria-label={`Assign ${k.label.toLowerCase()}`}
                  size="sm"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">
                    No {k.label.toLowerCase()}
                  </SelectItem>
                  {byKind(k.kind).map((u) => (
                    <SelectItem key={u.id} value={u.id}>
                      {u.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ))}
            <Button
              size="sm"
              disabled={picked.length === 0}
              onClick={() =>
                void run(async () => {
                  const r = await platformApi.assignDevices(picked, target);
                  setPicked([]);
                  return `Updated ${r.updated} device${r.updated === 1 ? "" : "s"}.`;
                })
              }
            >
              Assign {picked.length || ""} selected
            </Button>
          </div>
          <ul className="mt-3 max-h-80 space-y-1 overflow-auto text-sm">
            {(devices.data ?? [])
              .filter((d) => !d.RetiredAt)
              .map((d) => (
                <li key={d.ID}>
                  <label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={picked.includes(d.ID)}
                      onChange={(e) =>
                        setPicked(
                          e.target.checked
                            ? [...picked, d.ID]
                            : picked.filter((x) => x !== d.ID),
                        )
                      }
                    />
                    {d.Hostname}
                    <span className="text-muted-foreground">
                      {[
                        nameOf(d.BusinessUnitID),
                        nameOf(d.DepartmentID),
                        nameOf(d.LocationID),
                      ]
                        .filter(Boolean)
                        .join(" · ") || "unassigned"}
                    </span>
                  </label>
                </li>
              ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}
