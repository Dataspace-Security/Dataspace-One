import { useEffect, useState } from "react";
import { api, type FindingRow, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  Segmented,
} from "../components/ui";
import { CleanupTasks, CleanupToolbar } from "./CleanupTasks";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { Button } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { FileLock2, FileWarning, Layers, Tags } from "lucide-react";

const LABELS = ["RESTRICTED", "CONFIDENTIAL"];

// The four built-in floors a sidecar can name, the same set
// detection.ParseLabelName recognises on its own. A tenant's own custom
// labels (configured below) are appended to this at render time -- see
// floorOptions.
const BUILT_IN_FLOORS = [
  "HIGHLY_RESTRICTED",
  "RESTRICTED",
  "CONFIDENTIAL",
  "INTERNAL",
  "PUBLIC",
];

/** "Restricted" from RESTRICTED: the label as a word in a sentence. */
function labelWord(label: string): string {
  return label.charAt(0) + label.slice(1).toLowerCase();
}

/** Bytes as something a person reads. */
function size(bytes: number): string {
  if (bytes >= 1 << 30) return `${(bytes / (1 << 30)).toFixed(1)} GB`;
  if (bytes >= 1 << 20) return `${Math.round(bytes / (1 << 20))} MB`;
  if (bytes >= 1 << 10) return `${Math.round(bytes / (1 << 10))} KB`;
  return `${bytes} B`;
}

/** Detector counts as "aadhaar 412, pan 38". */
function describe(matches: Record<string, number>): string {
  return Object.entries(matches)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([detector, count]) => `${detector} ${count}`)
    .join(", ");
}

/**
 * Document-fingerprint hits on a file at rest -- Events.tsx's own
 * fingerprintSummary, same phrasing: not "this looks like" one of our
 * documents, this is one, or a verbatim excerpt of one.
 */
function fingerprintSummary(
  fingerprints: {
    name: string;
    matched: number;
    total: number;
    similarity: number;
  }[],
): string {
  const best = fingerprints.reduce((a, b) =>
    b.similarity > a.similarity ? b : a,
  );
  const names = fingerprints.map((f) => f.name).join(", ");
  return `${Math.round(best.similarity * 100)}% match to a known document (${names})`;
}

/**
 * The data map: sensitive data at rest.
 *
 * The events page answers "where is it going". This answers "where is it",
 * which is the half a customer usually asks first and the half that produces
 * the forty gigabytes of customer exports nobody knew about.
 */
export function Inventory({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [label, setLabel] = useState("RESTRICTED");
  const [floorBusy, setFloorBusy] = useState<string | undefined>();
  const [floorNote, setFloorNoteText] = useState<string | undefined>();
  // A command still queued for an offline device is information, not success.
  const [floorNoteTone, setFloorNoteTone] = useState<"success" | "info">(
    "success",
  );
  const setFloorNote = (
    text: string | undefined,
    tone: "success" | "info" = "success",
  ) => {
    setFloorNoteText(text);
    setFloorNoteTone(tone);
  };
  const [floorError, setFloorError] = useState<string | undefined>();
  const [newLabelName, setNewLabelName] = useState("");
  const [newLabelRank, setNewLabelRank] = useState("");
  const [labelFormBusy, setLabelFormBusy] = useState(false);
  const [labelFormError, setLabelFormError] = useState<string | undefined>();
  // The label hierarchy is configuration, not data: it opens in a side
  // sheet from the header, so the page itself is only what the scans found.
  const [labelsOpen, setLabelsOpen] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";
  // Clean-up tasks email people, so they take a triage role; an auditor reads.
  const canTriage = session.role !== "auditor";
  const [selected, setSelected] = useState<string[]>([]);
  const [cleanupNote, setCleanupNote] = useState<string | undefined>();
  const [cleanupKey, setCleanupKey] = useState(0);
  const toggle = (id: string) =>
    setSelected((s) =>
      s.includes(id) ? s.filter((x) => x !== id) : [...s, id],
    );

  const inventory = useAsync(() => api.inventory(), [], { onUnauthenticated });
  const findings = useAsync(
    () => api.findings({ label, limit: 200 }),
    [label],
    {
      onUnauthenticated,
    },
  );
  // A tenant's own custom labels, beyond the four built-in ones -- see
  // docs/features/01-detection-classification.md's "User-applied
  // classification" entry. Fetched for every signed-in user (reading the
  // hierarchy is not a fleet-changing action), used to populate the floor
  // select and, for admins, the management list below.
  const customLabels = useAsync(() => api.labels(), [], { onUnauthenticated });

  const rollup = inventory.data ?? [];
  const rows = findings.data ?? [];
  const floorOptions = [
    ...BUILT_IN_FLOORS,
    ...(customLabels.data ?? []).map((l) => l.name),
  ];

  /**
   * Remote label-floor write for one file: the console-dispatched side of
   * `dssonectl label set`/`clear`. A device that is offline is not an error —
   * the command stays queued and is answered whenever it next checks in, the
   * same "pending" shape Devices.tsx's own live query already reports.
   */
  const setFloor = async (f: FindingRow, floor: string) => {
    setFloorBusy(f.id);
    setFloorError(undefined);
    setFloorNote(undefined);
    try {
      const result = await api.setDeviceLabel(f.device_id, f.path, floor);
      const subject = f.hostname
        ? `${f.hostname}: ${shortPath(f.path)}`
        : shortPath(f.path);
      if (result.status === "pending") {
        setFloorNote(
          `${subject} — the device did not answer in time; it may be ` +
            "offline. The command stays queued and will be answered next " +
            "time it checks in.",
          "info",
        );
      } else if (result.status === "error") {
        setFloorError(`${subject}: ${result.error}`);
      } else if (floor === "") {
        setFloorNote(`${subject}: floor cleared.`);
      } else {
        setFloorNote(`${subject}: floor set to ${floor}.`);
      }
    } catch (err) {
      setFloorError(
        err instanceof Error ? err.message : "Could not set the label floor",
      );
    } finally {
      setFloorBusy(undefined);
    }
  };

  /** Adds or replaces one of the tenant's own custom labels. */
  const addLabel = async () => {
    const name = newLabelName.trim();
    // Number("") is 0, so an empty field has to be refused before it is read:
    // it was being saved as rank 0, the lowest, with no word of it.
    const rank = newLabelRank.trim() === "" ? NaN : Number(newLabelRank);
    if (!name || !Number.isFinite(rank)) {
      setLabelFormError("name and a numeric rank are both required");
      return;
    }
    setLabelFormBusy(true);
    setLabelFormError(undefined);
    try {
      await api.putLabel(name, rank);
      setNewLabelName("");
      setNewLabelRank("");
      customLabels.reload();
    } catch (err) {
      setLabelFormError(
        err instanceof Error ? err.message : "Could not add the label",
      );
    } finally {
      setLabelFormBusy(false);
    }
  };

  const removeLabel = async (name: string) => {
    setLabelFormBusy(true);
    setLabelFormError(undefined);
    try {
      await api.deleteLabel(name);
      customLabels.reload();
    } catch (err) {
      setLabelFormError(
        err instanceof Error ? err.message : "Could not remove the label",
      );
    } finally {
      setLabelFormBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Data at rest"
        description="What the last scan found on the fleet, and where it is sitting."
        actions={
          isAdmin ? (
            <Hint text="Opens the custom classification levels beyond PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED and HIGHLY_RESTRICTED, which the label floor on each file can use.">
              <Button intent="configure" onClick={() => setLabelsOpen(true)}>
                <Tags aria-hidden="true" />
                Label hierarchy
              </Button>
            </Hint>
          ) : undefined
        }
      />

      {isAdmin ? (
        <ScanExclusions onUnauthenticated={onUnauthenticated} />
      ) : null}

      {inventory.error ? <Notice>{inventory.error}</Notice> : null}
      {floorError ? <Notice>{floorError}</Notice> : null}
      {floorNote ? <Notice tone={floorNoteTone}>{floorNote}</Notice> : null}
      {cleanupNote ? <Notice tone="success">{cleanupNote}</Notice> : null}

      <div className="mb-4">
        {inventory.loading && !inventory.data ? (
          <StatBand cells={[]} loading />
        ) : rollup.length === 0 ? (
          <StatBand
            className="grid-cols-1 lg:grid-cols-1"
            cells={[
              {
                key: "none",
                icon: <Layers aria-hidden="true" />,
                tileTone: "slate",
                valueLabel: "—",
                label: "Nothing scanned yet",
                hint: "Agents scan weekly in the background; the first inventory appears after a device finishes a pass.",
              },
            ]}
          />
        ) : (
          <StatBand
            cells={rollup.map((row): StatCell => ({
              key: row.label,
              icon:
                row.label === "RESTRICTED" ? (
                  <FileLock2 aria-hidden="true" />
                ) : (
                  <FileWarning aria-hidden="true" />
                ),
              tileTone: row.label === "RESTRICTED" ? "warn" : "c2",
              value: row.files,
              label: `${labelWord(row.label)} files`,
              note:
                `${size(row.total_bytes)} across ${row.devices} ${row.devices === 1 ? "device" : "devices"}` +
                (row.exact_matches > 0
                  ? ` · ${row.exact_matches.toLocaleString()} hold your own records`
                  : ""),
              hint: `Files the last scans classified ${labelWord(row.label).toLowerCase()}, with their total size and how many devices hold them.`,
            }))}
          />
        )}
      </div>

      {isAdmin ? (
        <Sheet open={labelsOpen} onOpenChange={setLabelsOpen}>
          <SheetContent className="flex w-full flex-col gap-0 overflow-y-auto p-0 sm:w-[460px] sm:max-w-[460px]">
            <SheetHeader className="border-b border-border px-5 py-4">
              <SheetTitle className="text-[15px]">Label hierarchy</SheetTitle>
              <SheetDescription className="text-[13px]">
                Custom classification levels beyond PUBLIC, INTERNAL,
                CONFIDENTIAL, RESTRICTED and HIGHLY_RESTRICTED. Rank decides
                where a custom label sits: a label floor only ever raises a
                file&apos;s classification, never lowers it, so a label ranked
                above RESTRICTED (rank 3) outranks everything detection can
                produce on its own.
              </SheetDescription>
            </SheetHeader>
            <div className="flex flex-col gap-3 px-5 py-4">
              {labelFormError ? <Notice>{labelFormError}</Notice> : null}
              {(customLabels.data ?? []).length > 0 ? (
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th className="num">Rank</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {(customLabels.data ?? []).map((l) => (
                      <tr key={l.id}>
                        <td>{l.name}</td>
                        <td className="num">{l.rank}</td>
                        <td>
                          <ConfirmButton
                            className={buttonVariants({
                              variant: "outline",
                              size: "sm",
                            })}
                            danger
                            label="Remove"
                            armedLabel="Confirm remove"
                            disabled={labelFormBusy}
                            onConfirm={() => void removeLabel(l.name)}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <p className="m-0 text-[13px] text-muted-foreground">
                  No custom labels configured yet.
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  aria-label="Label name"
                  placeholder="Name (e.g. SECRET)"
                  value={newLabelName}
                  onChange={(e) => setNewLabelName(e.target.value)}
                  disabled={labelFormBusy}
                  className="min-w-0 flex-1"
                />
                <Input
                  type="number"
                  aria-label="Label rank"
                  placeholder="Rank"
                  value={newLabelRank}
                  onChange={(e) => setNewLabelRank(e.target.value)}
                  disabled={labelFormBusy}
                  style={{ width: 90 }}
                />
                <button
                  className={buttonVariants({ variant: "default" })}
                  onClick={() => void addLabel()}
                  disabled={labelFormBusy}
                >
                  {labelFormBusy ? "Saving…" : "Add label"}
                </button>
              </div>
            </div>
          </SheetContent>
        </Sheet>
      ) : null}

      <div className="mb-3">
        <Segmented
          kind="tabs"
          label="Classification"
          value={label}
          onChange={setLabel}
          options={LABELS.map((l) => ({
            value: l,
            label: labelWord(l),
            count: rollup.find((r) => r.label === l)?.files,
            hint: `Shows the files at rest the last scans classified ${labelWord(l).toLowerCase()}.`,
          }))}
        />
      </div>

      {canTriage ? (
        <CleanupToolbar
          selected={selected}
          onClear={() => setSelected([])}
          onCreated={(m) => {
            setCleanupNote(m);
            setCleanupKey((k) => k + 1);
          }}
        />
      ) : null}

      {findings.loading && !findings.data ? (
        <Loading />
      ) : findings.error ? (
        <Notice>{findings.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No {label.toLowerCase()} files found at rest.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  {canTriage ? (
                    <th>
                      <span className="sr-only">Select</span>
                    </th>
                  ) : null}
                  <th>File</th>
                  <th>Device</th>
                  <th className="num">Size</th>
                  <th>Contains</th>
                  <th>Last modified</th>
                  <th>First seen</th>
                  {isAdmin ? <th>Label floor</th> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((f: FindingRow) => (
                  <tr key={f.id}>
                    {canTriage ? (
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Select ${shortPath(f.path)}`}
                          checked={selected.includes(f.id)}
                          onChange={() => toggle(f.id)}
                        />
                      </td>
                    ) : null}
                    <td>
                      {/* Paths come off an endpoint and can contain anything a
                          user can name a file. React escapes it; the title
                          carries the full value. */}
                      <span className="path" title={f.path}>
                        {shortPath(f.path)}
                      </span>
                      {f.truncated ? (
                        <div className="tile-note">
                          counts are a floor; the file exceeded the scan budget
                        </div>
                      ) : null}
                      {f.user_applied ? (
                        <div
                          className="tile-note"
                          title="This label came from an operator's own sidecar label (dssonectl label set), not from a detector match or a dataset hit."
                        >
                          {label.toLowerCase()} via label floor
                        </div>
                      ) : null}
                    </td>
                    <td className="muted">{f.hostname || "—"}</td>
                    <td className="num">{size(f.size_bytes)}</td>
                    <td className="muted">
                      {describe(f.matches) || "—"}
                      {f.datasets.length > 0 ? (
                        <div className="tile-note attention">
                          {f.datasets
                            .map(
                              (d) =>
                                `${d.records} record${d.records === 1 ? "" : "s"} from ${d.dataset}`,
                            )
                            .join(", ")}
                        </div>
                      ) : null}
                      {f.fingerprints && f.fingerprints.length > 0 ? (
                        <div className="tile-note attention">
                          {fingerprintSummary(f.fingerprints)}
                        </div>
                      ) : null}
                    </td>
                    <td
                      className="muted"
                      title={absoluteTime(f.modified_at ?? null)}
                    >
                      {relativeTime(f.modified_at ?? null)}
                    </td>
                    <td className="muted" title={absoluteTime(f.first_seen)}>
                      {relativeTime(f.first_seen)}
                    </td>
                    {isAdmin ? (
                      <td>
                        <Select
                          disabled={floorBusy === f.id}
                          value=""
                          onValueChange={(value) => {
                            if (value)
                              void setFloor(f, value === "clear" ? "" : value);
                          }}
                        >
                          <SelectTrigger size="sm" className="w-auto">
                            <SelectValue
                              placeholder={
                                floorBusy === f.id ? "Setting…" : "Set floor…"
                              }
                            />
                          </SelectTrigger>
                          <SelectContent>
                            {floorOptions.map((l) => (
                              <SelectItem key={l} value={l}>
                                {l}
                              </SelectItem>
                            ))}
                            <SelectItem value="clear">Clear floor</SelectItem>
                          </SelectContent>
                        </Select>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <CleanupTasks
        canTriage={canTriage}
        reloadKey={cleanupKey}
        onUnauthenticated={onUnauthenticated}
      />

      <p className="tile-note" style={{ marginTop: 16 }}>
        A file leaves this list when a completed scan no longer finds it. Scans
        are rate-limited and pause while the machine is in use, so a full pass
        takes hours by design — an inventory that costs someone their laptop for
        an afternoon is one they will turn off.
      </p>
    </>
  );
}

function ScanExclusions({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const saved = useAsync(() => api.discoveryExclusions(), [], {
    onUnauthenticated,
  });
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  useEffect(() => {
    if (saved.data) setText(saved.data.join("\n"));
  }, [saved.data]);

  return (
    <section className="mb-4 rounded-lg border border-border bg-card p-4">
      <h2 className="m-0 text-sm font-semibold">Do not scan</h2>
      <p className="m-0 mt-1 text-[13px] text-foreground-secondary">
        One directory name or path per line. A name is skipped wherever it
        appears. A path is skipped with everything under it. A pattern that
        would skip a whole disk is refused. The list reaches agents on the next
        policy publish. Network shares, mail stores and databases are not
        scanned.
      </p>
      <textarea
        className="mt-2 min-h-20 w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm"
        value={text}
        onChange={(e) => setText(e.target.value)}
        aria-label="Directories the scan skips"
        placeholder={"exports\n/home/shared/archive"}
      />
      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}
      <Button
        className="mt-2"
        disabled={busy}
        onClick={() => {
          setBusy(true);
          setError(undefined);
          setNote(undefined);
          const patterns = text
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean);
          api
            .saveDiscoveryExclusions(patterns)
            .then((r) => {
              setText(r.patterns.join("\n"));
              setNote("Saved. Agents pick this up on the next policy publish.");
            })
            .catch((err: unknown) =>
              setError(err instanceof Error ? err.message : "Could not save"),
            )
            .finally(() => setBusy(false));
        }}
      >
        {busy ? "Saving…" : "Save exclusions"}
      </Button>
    </section>
  );
}
