import { useEffect, useState } from "react";
import {
  ORG_KINDS,
  platformApi,
  type OrgAssignment,
  type OrgUnit,
} from "../lib/platformGaps";

/** True when any dimension is set. */
export function hasOrgFilter(f: OrgAssignment): boolean {
  return ORG_KINDS.some((k) => !!f[k.param]);
}

/**
 * The tenant structure as filter dimensions on the device and incident
 * lists (PRD 15): business unit, department and location. Shows nothing
 * until the workspace has defined at least one unit, so a workspace that
 * does not use the structure sees the list as before.
 */
export function OrgFilter({
  value,
  onChange,
}: {
  value: OrgAssignment;
  onChange: (f: OrgAssignment) => void;
}) {
  const [units, setUnits] = useState<OrgUnit[]>([]);
  useEffect(() => {
    let live = true;
    platformApi
      .orgUnits()
      .then((r) => live && setUnits(r.units ?? []))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  if (units.length === 0) return null;
  return (
    <div
      className="flex flex-wrap items-center gap-2 text-[13px]"
      role="group"
      aria-label="Filter by organisation"
    >
      {ORG_KINDS.map((k) => {
        const of = units.filter((u) => u.kind === k.kind);
        if (of.length === 0) return null;
        return (
          <select
            key={k.kind}
            aria-label={k.label}
            value={value[k.param] ?? ""}
            onChange={(e) =>
              onChange({ ...value, [k.param]: e.target.value || undefined })
            }
            className="rounded border border-border bg-background px-2 py-1"
          >
            <option value="">All {k.plural.toLowerCase()}</option>
            {of.map((u) => (
              <option key={u.id} value={u.id}>
                {u.name}
              </option>
            ))}
          </select>
        );
      })}
    </div>
  );
}
