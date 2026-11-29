import { useId, useState } from "react";
import { api, type DeviceGroup } from "../lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { OwnBundleNote } from "./OwnBundleNote";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const TENANT_WIDE = "__tenant";
const NEW_GROUP = "__new";

/**
 * Which device group a token enrolls into: tenant-wide, an existing group, or
 * "New group…", which opens a name field and creates it (admins only, the
 * same as minting). A device's group is decided once, at enrollment, by the
 * token it used.
 */
export function GroupPicker({
  id,
  groups,
  value,
  onChange,
  onCreated,
  canCreate,
  onError,
}: {
  id?: string;
  groups: DeviceGroup[];
  /** The group id, or "" for tenant-wide. */
  value: string;
  onChange: (groupId: string) => void;
  /** After a new group is made, so the caller can reload the list. */
  onCreated?: () => void;
  canCreate: boolean;
  onError?: (message: string) => void;
}) {
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const nameId = useId();

  const add = async () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    setBusy(true);
    try {
      const group = await api.createDeviceGroup(trimmed);
      setName("");
      setAdding(false);
      onChange(group.ID);
      onCreated?.();
    } catch (err) {
      onError?.(err instanceof Error ? err.message : "Could not create group");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <Select
        value={value || TENANT_WIDE}
        onValueChange={(v) => {
          if (v === NEW_GROUP) {
            setAdding(true);
            return;
          }
          setAdding(false);
          onChange(v === TENANT_WIDE ? "" : v);
        }}
      >
        <SelectTrigger id={id} className="w-full min-w-0">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={TENANT_WIDE}>Tenant-wide (no group)</SelectItem>
          {groups.map((g) => (
            <SelectItem key={g.ID} value={g.ID}>
              {g.Name}
            </SelectItem>
          ))}
          {canCreate ? (
            <>
              <SelectSeparator />
              <SelectItem value={NEW_GROUP}>New group…</SelectItem>
            </>
          ) : null}
        </SelectContent>
      </Select>
      {!adding && value ? (
        <OwnBundleNote
          version={groups.find((g) => g.ID === value)?.own_bundle_version}
        />
      ) : null}
      {adding ? (
        <div className="flex min-w-0 gap-2">
          <label htmlFor={nameId} className="sr-only">
            New group name
          </label>
          <Input
            id={nameId}
            className="min-w-0 flex-1"
            placeholder="branch-laptops"
            value={name}
            autoFocus
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                void add();
              }
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-9"
            onClick={() => void add()}
            disabled={busy || !name.trim()}
          >
            {busy ? "Adding…" : "Add group"}
          </Button>
        </div>
      ) : null}
    </div>
  );
}
