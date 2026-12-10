import { useEffect, useState } from "react";
import {
  api,
  ApiError,
  type DeviceGroup,
  type GroupCondition,
  type GroupPreview,
  type GroupRule,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { ConfirmButton, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const OPS: { op: string; label: string }[] = [
  { op: "eq", label: "is" },
  { op: "ne", label: "is not" },
  { op: "contains", label: "contains" },
  { op: "prefix", label: "starts with" },
  { op: "in", label: "is one of (comma-separated)" },
  { op: "gt", label: "is more than" },
  { op: "lt", label: "is less than" },
  { op: "exists", label: "is known" },
];

const blank: GroupCondition = { field: "os", op: "eq", value: "" };

/** A rule in words, for the group list. */
export function describeRule(rule?: GroupRule): string {
  if (!rule) return "";
  const parts = rule.conditions.map((c) => {
    const op = OPS.find((o) => o.op === c.op)?.label ?? c.op;
    return c.op === "exists"
      ? `${c.field} ${op}`
      : `${c.field} ${op} ${c.value}`;
  });
  return parts.join(rule.match === "any" ? " or " : " and ");
}

/** "1 device matches now", "4 devices match now". */
export function matchingText(p: GroupPreview): string {
  let s =
    p.matching === 1
      ? "1 device matches now"
      : `${p.matching} devices match now`;
  if (p.pinned) {
    s += `, of which ${p.pinned} ${p.pinned === 1 ? "stays" : "stay"} in the static group ${p.pinned === 1 ? "it was" : "they were"} placed in`;
  }
  if (p.sample.length) {
    return `${s}: ${p.sample.join(", ")}${p.matching > p.sample.length ? ", ..." : ""}`;
  }
  return s + ".";
}

/**
 * Device groups (0571): static groups a person fills, and dynamic groups a
 * rule fills. A dynamic group is used everywhere a static one is: policy
 * scope, rings, maintenance windows, reports.
 */
export function DeviceGroups({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const fields = useAsync(
    () => (canEdit ? api.groupFields() : Promise.resolve({ fields: [] })),
    [canEdit],
    {
      onUnauthenticated,
    },
  );
  const [editing, setEditing] = useState<DeviceGroup | "new" | undefined>();
  const [renaming, setRenaming] = useState<{ id: string; name: string }>();
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();

  const run = async (fn: () => Promise<string | void>) => {
    setError(undefined);
    setNotice(undefined);
    try {
      const msg = await fn();
      if (msg) setNotice(msg);
      groups.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const list = groups.data ?? [];
  return (
    <section className="space-y-3">
      <h1 className="text-lg font-semibold">Device groups</h1>
      <p className="text-sm text-muted-foreground">
        A dynamic group's members are the devices its rule matches, checked
        again when a device's software or tag changes and every ten minutes. A
        device has one group: one you place in a static group by hand stays
        there; every other device joins the first dynamic group, lowest priority
        number first, whose rule it matches. Groups scope policies, rings,
        maintenance windows and reports the same way whichever kind they are.
      </p>
      {error && <Notice>{error}</Notice>}
      {notice && <Notice>{notice}</Notice>}
      {groups.error && <Notice>{groups.error}</Notice>}
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left">
            <th>Name</th>
            <th>Kind</th>
            <th>Rule</th>
            <th>Priority</th>
            <th>Devices</th>
            {canEdit && <th />}
          </tr>
        </thead>
        <tbody>
          {groups.data && list.length === 0 && (
            <tr className="border-t">
              <td
                colSpan={canEdit ? 6 : 5}
                className="py-3 text-center text-muted-foreground"
              >
                No device groups yet.
                {canEdit
                  ? " Create a dynamic group below, or a static group when you create an enrollment token."
                  : ""}
              </td>
            </tr>
          )}
          {list.map((g) => (
            <tr key={g.ID} className="border-t">
              <td>
                {renaming?.id === g.ID ? (
                  <form
                    className="flex items-center gap-1"
                    onSubmit={(e) => {
                      e.preventDefault();
                      const name = renaming.name.trim();
                      if (!name) return;
                      void run(async () => {
                        await api.renameDeviceGroup(g.ID, name);
                        setRenaming(undefined);
                        return `Renamed ${g.Name} to ${name}.`;
                      });
                    }}
                  >
                    <label htmlFor={`rename-${g.ID}`} className="sr-only">
                      New name for {g.Name}
                    </label>
                    <input
                      id={`rename-${g.ID}`}
                      className="rounded border px-2 py-1"
                      value={renaming.name}
                      maxLength={100}
                      onChange={(e) =>
                        setRenaming({ id: g.ID, name: e.target.value })
                      }
                    />
                    <Button
                      size="sm"
                      type="submit"
                      disabled={!renaming.name.trim()}
                    >
                      Save
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      type="button"
                      onClick={() => setRenaming(undefined)}
                    >
                      Cancel
                    </Button>
                  </form>
                ) : (
                  g.Name
                )}
              </td>
              <td>{g.kind === "dynamic" ? "Dynamic" : "Static"}</td>
              <td className="text-xs">{describeRule(g.rule)}</td>
              <td>{g.kind === "dynamic" ? g.priority : ""}</td>
              <td>{g.member_count ?? 0}</td>
              {canEdit && (
                <td className="text-right">
                  <span className="inline-flex gap-1">
                    {g.kind === "dynamic" && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setEditing(g)}
                      >
                        Edit rule
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Rename ${g.Name}`}
                      onClick={() => setRenaming({ id: g.ID, name: g.Name })}
                    >
                      Rename
                    </Button>
                    <ConfirmButton
                      label="Delete"
                      danger
                      onConfirm={() =>
                        void run(async () => {
                          await api.deleteDeviceGroup(g.ID);
                          return `Deleted ${g.Name}.`;
                        })
                      }
                    />
                  </span>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
      {canEdit && !editing && (
        <div className="flex gap-2">
          <Button size="sm" onClick={() => setEditing("new")}>
            New dynamic group
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() =>
              void run(async () => {
                const r = await api.evaluateGroups();
                return `Re-evaluated: ${r.devices_moved} device${r.devices_moved === 1 ? "" : "s"} moved.`;
              })
            }
          >
            Re-evaluate now
          </Button>
        </div>
      )}
      {canEdit && editing && (
        <RuleBuilder
          group={editing === "new" ? undefined : editing}
          fields={fields.data?.fields ?? []}
          onCancel={() => setEditing(undefined)}
          onSave={(name, rule, priority) =>
            run(async () => {
              if (editing === "new") {
                await api.createDynamicGroup(name, rule, priority);
                setEditing(undefined);
                return `Created ${name}.`;
              }
              const r = await api.updateGroupRule(editing.ID, rule, priority);
              setEditing(undefined);
              return `Saved: ${r.devices_moved} device${r.devices_moved === 1 ? "" : "s"} moved.`;
            })
          }
        />
      )}
    </section>
  );
}

function RuleBuilder({
  group,
  fields,
  onCancel,
  onSave,
}: {
  group?: DeviceGroup;
  fields: { name: string; label: string }[];
  onCancel: () => void;
  onSave: (name: string, rule: GroupRule, priority: number) => void;
}) {
  const [name, setName] = useState(group?.Name ?? "");
  const [priority, setPriority] = useState(group?.priority ?? 100);
  const [rule, setRule] = useState<GroupRule>(
    group?.rule ?? { match: "all", conditions: [{ ...blank }] },
  );
  const [preview, setPreview] = useState<GroupPreview>();
  const [previewError, setPreviewError] = useState<string>();

  // Live count: ask again a moment after the rule stops changing.
  const key = JSON.stringify(rule);
  useEffect(() => {
    const complete = rule.conditions.every(
      (c) => c.op === "exists" || c.value.trim() !== "",
    );
    if (!complete) {
      setPreview(undefined);
      return;
    }
    const t = setTimeout(() => {
      api
        .previewGroupRule(rule)
        .then((p) => {
          setPreview(p);
          setPreviewError(undefined);
        })
        .catch((err) => {
          setPreview(undefined);
          setPreviewError(
            err instanceof ApiError
              ? err.message
              : "The rule could not be checked.",
          );
        });
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const setCond = (i: number, c: Partial<GroupCondition>) =>
    setRule({
      ...rule,
      conditions: rule.conditions.map((x, j) => (j === i ? { ...x, ...c } : x)),
    });

  return (
    <div className="space-y-2 rounded border p-3 text-sm">
      {!group && (
        <input
          aria-label="Group name"
          className="rounded border px-2 py-1"
          placeholder="Group name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      )}
      <div className="flex flex-wrap items-center gap-1.5">
        Devices that match{" "}
        <Select
          value={rule.match}
          onValueChange={(v) => setRule({ ...rule, match: v as "all" | "any" })}
        >
          <SelectTrigger aria-label="Match" size="sm" className="w-auto">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all of</SelectItem>
            <SelectItem value="any">any of</SelectItem>
          </SelectContent>
        </Select>{" "}
        these:
      </div>
      {rule.conditions.map((c, i) => (
        <div key={i} className="flex flex-wrap items-center gap-2">
          <Select
            value={c.field}
            onValueChange={(v) => setCond(i, { field: v })}
          >
            <SelectTrigger
              aria-label={`Field ${i + 1}`}
              size="sm"
              className="w-auto"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(fields.length
                ? fields
                : [{ name: c.field, label: c.field }]
              ).map((f) => (
                <SelectItem key={f.name} value={f.name}>
                  {f.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={c.op} onValueChange={(v) => setCond(i, { op: v })}>
            <SelectTrigger
              aria-label={`Operator ${i + 1}`}
              size="sm"
              className="w-auto"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {OPS.map((o) => (
                <SelectItem key={o.op} value={o.op}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {c.op !== "exists" && (
            <input
              aria-label={`Value ${i + 1}`}
              className="rounded border px-2 py-1"
              value={c.value}
              onChange={(e) => setCond(i, { value: e.target.value })}
            />
          )}
          {rule.conditions.length > 1 && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                setRule({
                  ...rule,
                  conditions: rule.conditions.filter((_, j) => j !== i),
                })
              }
            >
              Remove
            </Button>
          )}
        </div>
      ))}
      {rule.conditions.length < 20 && (
        <Button
          size="sm"
          variant="ghost"
          onClick={() =>
            setRule({ ...rule, conditions: [...rule.conditions, { ...blank }] })
          }
        >
          Add condition
        </Button>
      )}
      <label className="block">
        Priority (lower is checked first){" "}
        <input
          aria-label="Priority"
          type="number"
          min={1}
          max={10000}
          className="w-24 rounded border px-2 py-1"
          value={priority}
          onChange={(e) => setPriority(Number(e.target.value))}
        />
      </label>
      <p aria-live="polite">
        {previewError ??
          (preview
            ? matchingText(preview)
            : "Complete the rule to see how many devices it matches.")}
      </p>
      <div className="flex gap-2">
        <Button
          size="sm"
          disabled={!group && !name.trim()}
          onClick={() => onSave(name.trim(), rule, priority)}
        >
          {group ? "Save rule" : "Create group"}
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
