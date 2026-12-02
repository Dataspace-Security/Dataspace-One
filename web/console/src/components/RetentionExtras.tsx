import { useState } from "react";
import { Link } from "react-router-dom";
import { FileArchive, History } from "lucide-react";
import {
  retentionExtrasApi,
  type DsarRequest,
  type RetentionRun,
} from "../lib/api-p8";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import { InfoTooltip } from "./InfoTooltip";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { StatusChip } from "@/components/ui/status-chip";

/*
 * gaps-p8, GC10: the Data retention page's deletion log (a sheet behind the
 * header's "Deletion log" button) and the data-request log under the
 * "Requests about a person's data" card, with the ZIP export.
 */

const LINK = "text-link underline-offset-4 hover:underline";

/** "28 Nov, 14:10" in the viewer's zone. */
export function dayTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

/** "2 Nov" (with the year when it is not this year). */
export function shortDay(iso: string, now = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
    ...(d.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }),
  });
}

const KIND_LABELS: [keyof RetentionRun, string][] = [
  ["events", "events"],
  ["evidence", "evidence copies"],
  ["incidents", "incidents"],
  ["archived_events", "archived events"],
  ["employee_reports", "employee reports"],
];

/** "12 events · 3 evidence copies", the non-zero kinds of one pass. */
export function runSummary(r: RetentionRun): string {
  const parts = KIND_LABELS.flatMap(([k, label]) => {
    const n = r[k];
    return typeof n === "number" && n > 0
      ? [`${n.toLocaleString()} ${label}`]
      : [];
  });
  return parts.length ? parts.join(" · ") : "Nothing deleted";
}

/** The header button and the sheet listing what each pass deleted. */
export function DeletionLogButton() {
  const [open, setOpen] = useState(false);
  const [all, setAll] = useState(false);
  const log = useAsync(
    () =>
      open ? retentionExtrasApi.deletionLog(all) : Promise.resolve(undefined),
    [open, all],
  );
  return (
    <>
      <InfoTooltip text="Lists what each retention pass deleted, by kind and count; the list itself holds no deleted content.">
        <Button intent="export" size="sm" onClick={() => setOpen(true)}>
          <History aria-hidden="true" />
          Deletion log
        </Button>
      </InfoTooltip>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent className="flex w-full flex-col gap-0 sm:max-w-[480px]">
          <SheetHeader className="border-b border-border">
            <SheetTitle>Deletion log</SheetTitle>
            <SheetDescription>
              What the retention sweep deleted, by kind and count. Each pass
              that deleted something is also in the{" "}
              <Link to="/audit?action=retention.swept" className={LINK}>
                audit log
              </Link>
              .
            </SheetDescription>
          </SheetHeader>
          <div className="flex items-center gap-2 border-b border-border px-4 py-2.5 text-[13px] text-foreground-secondary">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={all}
                onChange={(e) => setAll(e.target.checked)}
              />
              Show passes that deleted nothing
            </label>
            {log.data?.last_run_at ? (
              <span className="ml-auto tabular-nums">
                Last pass {dayTime(log.data.last_run_at)}
              </span>
            ) : null}
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {log.error ? (
              <div className="p-4">
                <Notice>{log.error}</Notice>
              </div>
            ) : !log.data ? (
              <div className="p-4 text-[13px] text-foreground-secondary">
                Loading…
              </div>
            ) : log.data.runs.length === 0 ? (
              <div className="p-4 text-[13px] text-foreground-secondary">
                {log.data.last_run_at
                  ? "No pass has deleted anything yet: nothing here is past its retention period."
                  : "The retention sweep has not run over this workspace yet."}
              </div>
            ) : (
              <ul aria-label="Retention passes" className="m-0 list-none p-0">
                {log.data.runs.map((r) => (
                  <li
                    key={r.ran_at}
                    className="border-b border-border px-4 py-3 text-[13px]"
                  >
                    <div className="flex items-center gap-2">
                      <b className="font-medium tabular-nums text-foreground">
                        {dayTime(r.ran_at)}
                      </b>
                      {r.held ? (
                        <StatusChip tone="warning">
                          {r.held === "scoped" ? "Scoped hold" : "Legal hold"}
                        </StatusChip>
                      ) : null}
                    </div>
                    <div className="mt-0.5 text-foreground-secondary tabular-nums">
                      {runSummary(r)}
                    </div>
                    {r.capped && r.capped.length > 0 ? (
                      <div className="mt-0.5 text-[12px] text-tone-warning-fg">
                        More to delete next pass:{" "}
                        {r.capped.join(", ").replace(/_/g, " ")}
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </>
  );
}

const REQUEST_LABEL: Record<DsarRequest["kind"], string> = {
  export: "Export",
  export_zip: "Export · ZIP",
  erase: "Erase",
};

/** The Result column: what happened, from the server's outcome. */
export function requestResult(r: DsarRequest): {
  text: string;
  tone: "success" | "warning" | "neutral";
} {
  const n = r.row_count.toLocaleString();
  const one = r.row_count === 1;
  if (r.outcome === "withheld")
    return {
      text: `Kept · legal hold (${n} ${one ? "row" : "rows"})`,
      tone: "warning",
    };
  if (r.outcome === "erased")
    return { text: `Erased ${n} ${one ? "row" : "rows"}`, tone: "success" };
  return { text: `${n} ${one ? "record" : "records"} found`, tone: "neutral" };
}

/** Who an unnamed request was about (D7). Only an erasure that erased
 *  leaves "Erased person"; a withheld erasure or a later lookup is unnamed
 *  because an earlier erasure removed the address, not because this one
 *  erased anything. */
export function requestSubject(r: DsarRequest): string {
  if (r.subject) return r.subject;
  return r.outcome === "erased"
    ? "Erased person"
    : "Not named · erased earlier";
}

function requestSubjectNote(r: DsarRequest): string {
  return r.outcome === "erased"
    ? "This request erased the person, so their address is no longer kept."
    : "An earlier erasure removed this person's address, so it is not written back here.";
}

/** The request log under the DSAR card, with the ZIP export. Admin only
 *  (the page shows it only to owners and admins, as the server does). */
export function DsarRequestLog({ reloadKey = 0 }: { reloadKey?: number }) {
  const [tick, setTick] = useState(0);
  // Refreshed every 20 s: an export or erasure run from the card above
  // lands here without a reload.
  const log = useAsync(
    () => retentionExtrasApi.dsarRequests(90),
    [reloadKey, tick],
    {
      refreshMs: 20_000,
    },
  );
  const [zipOpen, setZipOpen] = useState(false);
  const [who, setWho] = useState("");
  const [busy, setBusy] = useState(false);
  const [zipError, setZipError] = useState<string | undefined>();
  const valid = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(who.trim());

  const download = async () => {
    if (!valid) return;
    setBusy(true);
    setZipError(undefined);
    try {
      await retentionExtrasApi.downloadDsarZip(who.trim().toLowerCase());
      setZipOpen(false);
      setWho("");
      setTick((t) => t + 1);
    } catch (err) {
      setZipError(
        err instanceof Error ? err.message : "Could not build the ZIP",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-labelledby="dsar-log-title"
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      <div className="flex flex-wrap items-center gap-2 px-5 pt-4 pb-3">
        <div className="min-w-0 flex-1">
          <h3
            id="dsar-log-title"
            className="text-[14px] font-semibold text-foreground"
          >
            Requests in the last 90 days
          </h3>
          <p className="text-[12.5px] text-foreground-secondary">
            Each export and erasure run here; an erased person is no longer
            named.
          </p>
        </div>
        <InfoTooltip text="Downloads everything DSS ONE holds about one person as a ZIP: the JSON export, a readable summary and a manifest with each file's SHA-256; the person is not told.">
          <Button intent="export" size="sm" onClick={() => setZipOpen(true)}>
            <FileArchive aria-hidden="true" />
            Export as ZIP…
          </Button>
        </InfoTooltip>
      </div>
      {log.error ? (
        <div className="px-5 pb-4">
          <Notice>{log.error}</Notice>
        </div>
      ) : !log.data ? (
        <div className="px-5 pb-4 text-[13px] text-foreground-secondary">
          Loading…
        </div>
      ) : log.data.requests.length === 0 ? (
        <div className="border-t border-border px-5 py-3.5 text-[13px] text-foreground-secondary">
          No requests in the last 90 days.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-[13px]">
            <thead>
              <tr className="border-t border-border bg-head text-left text-xs font-medium text-foreground-secondary">
                <th className="px-5 py-2 font-medium">Request</th>
                <th className="px-3 py-2 font-medium">Person</th>
                <th className="px-3 py-2 font-medium">Received</th>
                <th className="px-5 py-2 font-medium">Result</th>
              </tr>
            </thead>
            <tbody>
              {log.data.requests.map((r) => {
                const res = requestResult(r);
                return (
                  <tr key={r.id} className="border-t border-border">
                    <td className="px-5 py-2.5 font-medium text-foreground">
                      {REQUEST_LABEL[r.kind]}
                    </td>
                    <td
                      className="max-w-[180px] truncate px-3 py-2.5"
                      title={r.subject ?? requestSubjectNote(r)}
                    >
                      {r.subject ?? (
                        <span className="text-foreground-secondary">
                          {requestSubject(r)}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap text-foreground-secondary tabular-nums">
                      <span title={`by ${r.requested_by_email}`}>
                        {shortDay(r.requested_at)}
                      </span>
                    </td>
                    <td className="px-5 py-2.5">
                      <StatusChip tone={res.tone}>{res.text}</StatusChip>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <Dialog
        open={zipOpen}
        onOpenChange={(o) => {
          if (busy) return;
          setZipOpen(o);
          if (!o) setZipError(undefined);
        }}
      >
        <DialogContent>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void download();
            }}
          >
            <DialogHeader>
              <DialogTitle>Export a person&rsquo;s data as a ZIP</DialogTitle>
              <DialogDescription>
                The ZIP holds the JSON export, a readable summary and a manifest
                with each file&rsquo;s SHA-256. Match evidence is not included.
                The export is recorded in the audit log.
              </DialogDescription>
            </DialogHeader>
            <div className="mt-3 flex flex-col gap-1.5">
              <Label htmlFor="dsar-zip-person">Email address</Label>
              <Input
                id="dsar-zip-person"
                type="email"
                value={who}
                onChange={(e) => setWho(e.target.value)}
                placeholder="name@company.com"
              />
            </div>
            {zipError ? (
              <div className="mt-3">
                <Notice>{zipError}</Notice>
              </div>
            ) : null}
            <DialogFooter className="mt-3">
              <Button
                type="button"
                intent="neutral"
                disabled={busy}
                onClick={() => setZipOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={busy || !valid}>
                {busy ? "Building…" : "Download ZIP"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </section>
  );
}
