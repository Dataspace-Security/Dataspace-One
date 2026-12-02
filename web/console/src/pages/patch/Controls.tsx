import { useState } from "react";
import {
  controlStatusLabel,
  controlStatusTone,
  patchLiveApi,
  type CompensatingControl,
  type ControlInput,
  type PatchUpdate,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { ConfirmReason, EmptyState, Notice } from "../../components/ui";
import { Input } from "@/components/ui/input";
import { DateField } from "../../components/date-time";
import { Hint } from "@/components/ui/hint";
import { X } from "lucide-react";
import { api } from "../../lib/api";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { CARD, PanelHead, TABLE_CARD, ToneBadge } from "./shared";

/**
 * The register of compensating controls, on the Patches page.
 *
 * For a vulnerability that cannot be patched yet: the CVE or patch, which
 * devices, what stands in for the patch, who owns it and when it is looked at
 * again. An active control keeps the patch from counting against those
 * devices' compliance; once the review date passes it counts again, and the
 * register says the review is overdue.
 */
export function ControlsPanel({
  isAdmin,
  updates,
  onChanged,
}: {
  isAdmin: boolean;
  /** The patch list, to name packages and offer them in the form. */
  updates: readonly PatchUpdate[];
  onChanged: () => void;
}) {
  const [all, setAll] = useState(false);
  const list = useAsync(() => patchLiveApi.controls(all), [all]);
  const [adding, setAdding] = useState(false);
  const [retiring, setRetiring] = useState<CompensatingControl | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const kinds = list.data?.kinds ?? {};
  const rows = list.data?.controls ?? [];
  const title = (id: string) =>
    updates.find((u) => u.package_id === id)?.title ?? id;

  const done = () => {
    list.reload();
    onChanged();
  };

  return (
    <section
      aria-label="Compensating controls"
      id="controls"
      className="mt-6 flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Compensating controls"
        description="What stands in for a patch that cannot be installed yet, on which devices, who owns it and when it is reviewed."
        actions={
          <>
            <label className="checkbox !mb-0">
              <input
                type="checkbox"
                checked={all}
                onChange={(e) => setAll(e.target.checked)}
              />
              Show retired
            </label>
            {isAdmin ? (
              <Button
                type="button"
                intent={adding ? "neutral" : "approve"}
                onClick={() => setAdding((v) => !v)}
              >
                {adding ? "Close form" : "Record a control"}
              </Button>
            ) : null}
          </>
        }
      />
      {error ? <Notice>{error}</Notice> : null}
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {adding && isAdmin ? (
        <ControlForm
          kinds={kinds}
          updates={updates}
          onSaved={() => {
            setAdding(false);
            done();
          }}
        />
      ) : null}
      {retiring ? (
        <ConfirmReason
          title={`Retire the control on ${retiring.cve || title(retiring.package_id)}`}
          body="It stays in the register as history and stops standing in for the patch. The reason goes to the audit log."
          confirmLabel="Retire"
          busy={busy}
          onConfirm={(reason) => {
            setBusy(true);
            setError(undefined);
            patchLiveApi
              .retireControl(retiring.id, reason)
              .then(() => {
                setRetiring(undefined);
                done();
              })
              .catch((err) =>
                setError(
                  err instanceof Error ? err.message : "Could not retire it",
                ),
              )
              .finally(() => setBusy(false));
          }}
          onCancel={() => setRetiring(undefined)}
        />
      ) : null}
      {list.data && rows.length === 0 ? (
        <EmptyState>
          No compensating controls. Record one for a vulnerability that cannot
          be patched yet, so the exception has an owner and a review date.
        </EmptyState>
      ) : null}
      {rows.length > 0 ? (
        <div className={TABLE_CARD}>
          <table className="table-cards">
            <thead>
              <tr>
                <th>Vulnerability</th>
                <th>Control</th>
                <th>Devices</th>
                <th>Owner</th>
                <th>Review</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr key={c.id}>
                  <td data-label="Vulnerability">
                    <span className="font-mono font-semibold">
                      {c.cve || "—"}
                    </span>
                    {c.package_id ? (
                      <div className="text-xs text-muted-foreground">
                        {title(c.package_id)}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Control">
                    {kinds[c.control] ?? c.control}
                    {c.description ? (
                      <div className="text-xs text-muted-foreground">
                        {c.description}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Devices">
                    {c.endpoint_ids.length === 0
                      ? "every affected device"
                      : `${c.endpoint_ids.length} device${c.endpoint_ids.length === 1 ? "" : "s"}`}
                  </td>
                  <td data-label="Owner">{c.owner}</td>
                  <td data-label="Review">
                    <ToneBadge tone={controlStatusTone(c.status)}>
                      {controlStatusLabel(c.status)}
                    </ToneBadge>
                    <div className="text-xs text-muted-foreground">
                      {c.review_date}
                    </div>
                  </td>
                  <td data-label="Actions" data-wide>
                    {isAdmin && c.status !== "retired" ? (
                      <Button
                        type="button"
                        size="sm"
                        intent="danger"
                        onClick={() => setRetiring(c)}
                      >
                        Retire
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}

function ControlForm({
  kinds,
  updates,
  onSaved,
}: {
  kinds: Record<string, string>;
  updates: readonly PatchUpdate[];
  onSaved: () => void;
}) {
  const inAMonth = new Date(Date.now() + 30 * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const [c, setC] = useState<ControlInput>({
    cve: "",
    package_id: "",
    endpoint_ids: [],
    control: "isolated_network",
    description: "",
    owner: "",
    review_date: inAMonth,
  });
  // The devices it covers, picked by name from the fleet (none picked: every
  // affected device), instead of pasted ids.
  const fleet = useAsync(() => api.devices(), []);
  const [picked, setPicked] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const ready =
    (c.cve.trim() !== "" || c.package_id !== "") &&
    c.owner.trim() !== "" &&
    c.review_date !== "";

  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await patchLiveApi.createControl({ ...c, endpoint_ids: picked });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not record it");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) void submit();
      }}
    >
      <h3 className="m-0 mb-3 text-[15px] font-semibold tracking-tight">
        Record a compensating control
      </h3>
      {error ? <Notice>{error}</Notice> : null}
      <div className="field">
        <label htmlFor="ctl-cve">CVE</label>
        <Input
          id="ctl-cve"
          className="input mono"
          placeholder="CVE-2026-12345"
          value={c.cve}
          onChange={(e) => setC({ ...c, cve: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor="ctl-pkg">Patch this stands in for</label>
        <Select
          value={c.package_id || "none"}
          onValueChange={(v) =>
            setC({ ...c, package_id: v === "none" ? "" : v })
          }
        >
          <SelectTrigger id="ctl-pkg" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="none">
              No single package. Name the CVE instead.
            </SelectItem>
            {updates.map((u) => (
              <SelectItem key={u.package_id} value={u.package_id}>
                {u.title}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <label htmlFor="ctl-kind">What stands in for the patch</label>
        <Select
          value={c.control}
          onValueChange={(v) => setC({ ...c, control: v })}
        >
          <SelectTrigger id="ctl-kind" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {Object.entries(kinds).map(([k, label]) => (
              <SelectItem key={k} value={k}>
                {label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="field">
        <label htmlFor="ctl-desc">What exactly is done</label>
        <Input
          id="ctl-desc"
          value={c.description}
          onChange={(e) => setC({ ...c, description: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor="ctl-devices">
          Devices{" "}
          <Hint text="The devices this control covers; with none chosen it covers every device the CVE or patch affects.">
            <span
              tabIndex={0}
              className="cursor-help font-normal text-muted-foreground"
            >
              (none chosen: every affected device)
            </span>
          </Hint>
        </label>
        {picked.length > 0 ? (
          <div
            className="mb-1.5 flex flex-wrap gap-1.5"
            aria-label="Chosen devices"
          >
            {picked.map((id) => {
              const name =
                (fleet.data ?? []).find((d) => d.ID === id)?.Hostname ?? id;
              return (
                <span
                  key={id}
                  className="inline-flex h-6 items-center gap-1 rounded-[6px] bg-selection px-2 text-xs text-selection-foreground"
                >
                  {name}
                  <button
                    type="button"
                    aria-label={`Remove ${name}`}
                    onClick={() => setPicked(picked.filter((x) => x !== id))}
                    className="inline-flex cursor-pointer"
                  >
                    <X className="size-3" aria-hidden="true" />
                  </button>
                </span>
              );
            })}
          </div>
        ) : null}
        <Input
          id="ctl-devices"
          placeholder="Filter devices by name"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <div
          role="group"
          aria-label="Devices"
          className="mt-1.5 max-h-[160px] overflow-y-auto rounded-lg border border-border bg-card p-2"
        >
          {fleet.loading && !fleet.data ? (
            <div className="px-1 py-0.5 text-[13px] text-foreground-secondary">
              Loading devices…
            </div>
          ) : fleet.error && !fleet.data ? (
            <div className="px-1 py-0.5 text-[13px] text-foreground-secondary">
              Couldn&apos;t load the devices.
            </div>
          ) : null}
          {(fleet.data ?? [])
            .filter((d) => !d.RetiredAt)
            .filter(
              (d) =>
                !filter.trim() ||
                d.Hostname.toLowerCase().includes(filter.trim().toLowerCase()),
            )
            .map((d) => (
              <label
                key={d.ID}
                className="flex cursor-pointer items-center gap-2 rounded-md px-1 py-0.5 text-sm hover:bg-muted"
              >
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  checked={picked.includes(d.ID)}
                  onChange={() =>
                    setPicked(
                      picked.includes(d.ID)
                        ? picked.filter((x) => x !== d.ID)
                        : [...picked, d.ID],
                    )
                  }
                />
                {d.Hostname}
              </label>
            ))}
        </div>
      </div>
      <div className="field">
        <label htmlFor="ctl-owner">Owner</label>
        <Input
          id="ctl-owner"
          value={c.owner}
          onChange={(e) => setC({ ...c, owner: e.target.value })}
        />
      </div>
      <DateField
        id="ctl-review"
        label="Review by (within a year)"
        value={c.review_date}
        onChange={(v) => setC({ ...c, review_date: v })}
      />
      <Button type="submit" disabled={busy || !ready}>
        {busy ? "Saving…" : "Record control"}
      </Button>
    </form>
  );
}
