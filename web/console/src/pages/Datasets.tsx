import { useState } from "react";
import { motion } from "motion/react";
import {
  Database,
  FileText,
  HardDrive,
  Link2,
  Rows3,
  Upload,
} from "lucide-react";
import { api, type DatasetSummary, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Notice } from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { RowMenu, type RowMenuItem } from "../components/RowMenu";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  FieldLabel,
  FootNote,
  SectionCard,
  TD,
  TH,
  TR,
  TableCard,
} from "./protectParts";

/**
 * Exact-match datasets.
 *
 * The page a privacy reviewer will ask to see, so it says plainly what happens
 * to the file: it is read, hashed, and dropped. Nothing here offers to download
 * a dataset back, because there is nothing to download — the server holds a
 * Bloom filter and a row count.
 */
export function Datasets({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const datasets = useAsync(() => api.datasets(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  // The dataset whose Delete was chosen, while its confirm is open.
  const [deleting, setDeleting] = useState<string | undefined>();
  const stagger = useStaggerContainer();

  const isAdmin = session.role === "owner" || session.role === "admin";

  const upload = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Captured before the await: React 19 nulls currentTarget once the handler
    // yields, and reading it afterwards throws on a request that succeeded.
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = String(data.get("name") ?? "").trim();
    const file = data.get("file");

    if (!(file instanceof File) || file.size === 0) {
      setError("Choose a CSV file to index.");
      return;
    }

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      // Streamed as the request body rather than read into a string here: the
      // browser should not hold the customer list in memory any longer than the
      // server does.
      const summary = await api.uploadDataset(name, file);
      setResult(
        `Indexed ${summary.indexed.toLocaleString()} of ${summary.rows.toLocaleString()} rows ` +
          `across ${summary.fields.length} columns (${Math.round(summary.size_bytes / 1024)} KB index).` +
          (summary.skipped > 0
            ? ` ${summary.skipped.toLocaleString()} rows contributed nothing — check the delimiter.`
            : "") +
          (summary.linked
            ? " A match needs two values from the same customer."
            : " Too large to link its columns: this dataset matches any two of its values on a line. Upload fewer columns to match by customer."),
      );
      form.reset();
      datasets.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not index the file");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteDataset(name);
      datasets.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = datasets.data ?? [];
  const loading = datasets.loading && !datasets.data;
  const records = rows.reduce((n, d) => n + d.records, 0);
  const linked = rows.filter((d) => d.linked).length;
  const kb = rows.reduce((n, d) => n + Math.round(d.size_bytes / 1024), 0);

  const cells: StatCell[] = [
    {
      key: "datasets",
      icon: <Database aria-hidden="true" />,
      tileTone: "indigo",
      value: rows.length,
      label: rows.length === 1 ? "dataset indexed" : "datasets indexed",
    },
    {
      key: "records",
      icon: <Rows3 aria-hidden="true" />,
      tileTone: "sky",
      value: records,
      label: "records",
    },
    {
      key: "linked",
      icon: <Link2 aria-hidden="true" />,
      tileTone: "emerald",
      valueLabel: `${linked} / ${rows.length}`,
      label: "match by same customer",
      hint: "A linked dataset matches only when two values on a line come from one customer's row; the others match any two of their values.",
    },
    {
      key: "size",
      icon: <HardDrive aria-hidden="true" />,
      tileTone: "orange",
      value: kb,
      unit: "KB",
      label: "of index kept",
      hint: "The filters, row counts and column names are all that is kept; the CSV itself is discarded.",
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Your records"
          description="Exact data matching: detect your own records, not anything shaped like a record."
        />
      </motion.div>
      <PlanNotice feature="edm" />

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {error ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{error}</Notice>
        </motion.div>
      ) : null}
      {result ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="success">{result}</Notice>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <SectionCard
          title="What happens to the file"
          icon={
            <IconTile tone="emerald">
              <FileText aria-hidden="true" />
            </IconTile>
          }
          description="The CSV is read a row at a time, hashed into a filter and discarded."
        >
          <div className="flex flex-col gap-2 text-[13px] text-foreground-secondary">
            <p>
              The CSV is read a row at a time, hashed into a filter, and
              discarded. It is never written to disk, never stored, and never
              logged — what is kept is a filter, a row count, and your column
              names. There is therefore nothing to download back, and a leaked
              database backup contains none of it.
            </p>
            <p>
              A file matches when two values from the same customer appear on
              the same line: a name and that person&apos;s PAN, not one
              customer&apos;s name beside another&apos;s. One value on its own
              is a city or a common surname, so it never matches alone. A
              dataset too wide or too large to link its columns is marked below;
              it matches any two of its values on a line, so index the
              identifying columns.
            </p>
          </div>

          {isAdmin ? (
            <form
              className="mt-4 flex flex-wrap items-end gap-3 border-t border-border pt-4"
              onSubmit={upload}
            >
              <div className="min-w-48">
                <FieldLabel htmlFor="dataset-name">Name</FieldLabel>
                <Input
                  id="dataset-name"
                  name="name"
                  placeholder="customers"
                  pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                  title="Lowercase letters, digits, hyphen or underscore"
                  required
                />
              </div>
              <div className="min-w-64 flex-1">
                <FieldLabel htmlFor="dataset-file">
                  CSV, with a header row
                </FieldLabel>
                <Input
                  id="dataset-file"
                  name="file"
                  type="file"
                  accept=".csv,text/csv"
                  required
                />
              </div>
              <InfoTooltip text="Reads the CSV, keeps its filter and discards the file. Policies can use it from the next publish.">
                <Button type="submit" disabled={busy}>
                  <Upload aria-hidden="true" />
                  {busy ? "Indexing…" : "Index"}
                </Button>
              </InfoTooltip>
            </form>
          ) : (
            <p className="mt-3 text-[13px] text-tone-warning-fg">
              Uploading a dataset requires an admin role.
            </p>
          )}
        </SectionCard>
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        {loading ? (
          <BlockSkeleton label="Loading datasets" rows={4} />
        ) : datasets.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="datasets"
              onRetry={datasets.reload}
              hint={datasets.error}
            />
          </div>
        ) : (
          <TableCard
            footer={
              rows.length > 0 ? (
                <span>
                  {rows.length} {rows.length === 1 ? "dataset" : "datasets"} ·{" "}
                  {records.toLocaleString()} records
                </span>
              ) : undefined
            }
          >
            {rows.length === 0 ? (
              <EmptyState
                title="No datasets indexed."
                hint={
                  'Policies can still match on detectors; exact matching adds "and it is one of ours".'
                }
              />
            ) : (
              <div className="max-w-full overflow-x-auto">
                <table className="w-full border-collapse text-sm">
                  <thead>
                    <tr className="bg-head">
                      <th scope="col" className={TH}>
                        Name
                      </th>
                      <th scope="col" className={TH}>
                        Columns
                      </th>
                      <th scope="col" className={`${TH} text-right`}>
                        Records
                      </th>
                      <th scope="col" className={TH}>
                        Matching
                      </th>
                      <th scope="col" className={`${TH} text-right`}>
                        Index size
                      </th>
                      <th scope="col" className={TH}>
                        Updated
                      </th>
                      {isAdmin ? (
                        <th scope="col" className={`${TH} w-11`}>
                          <span className="sr-only">Actions</span>
                        </th>
                      ) : null}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((d: DatasetSummary) => (
                      <tr key={d.id} className={TR}>
                        <td className={TD}>
                          <div className="flex items-center gap-2.5">
                            <IconTile
                              tone="orange"
                              size="sm"
                              className="size-8 rounded-[9px]"
                            >
                              <Database aria-hidden="true" />
                            </IconTile>
                            <code className="font-mono text-[12.5px] text-foreground">
                              {d.name}
                            </code>
                          </div>
                        </td>
                        <td
                          className={`${TD} text-[13px] text-foreground-secondary`}
                        >
                          {d.fields.join(", ")}
                        </td>
                        <td className={`${TD} text-right tabular-nums`}>
                          {d.records.toLocaleString()}
                        </td>
                        <td className={TD}>
                          <InfoTooltip
                            text={
                              d.linked
                                ? "A line matches only when two of its values come from one customer's row."
                                : "Uploaded before same-customer matching, or too large to link: any two of its values on a line match. Re-upload to link it."
                            }
                          >
                            <span tabIndex={0} className="inline-flex">
                              <StatusChip
                                tone={d.linked ? "success" : "warning"}
                                variant="tint"
                              >
                                {d.linked ? "same customer" : "any two values"}
                              </StatusChip>
                            </span>
                          </InfoTooltip>
                        </td>
                        <td className={`${TD} text-right tabular-nums`}>
                          {Math.round(d.size_bytes / 1024).toLocaleString()} KB
                        </td>
                        <td
                          className={`${TD} text-[13px] text-foreground-secondary`}
                          title={absoluteTime(d.updated_at)}
                        >
                          {relativeTime(d.updated_at)}
                        </td>
                        {isAdmin ? (
                          <RowMenu
                            subject={d.name}
                            items={DELETE_ONLY}
                            onAction={() => setDeleting(d.name)}
                          />
                        ) : null}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </TableCard>
        )}
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <FootNote>
          Re-uploading under the same name replaces the index. That is
          deliberate: a dataset mirrors a system of record you re-export, and
          keeping the previous filter would mean keeping a record of who was a
          customer yesterday.
        </FootNote>
      </motion.div>

      <AlertDialog
        open={!!deleting}
        onOpenChange={(open) => {
          if (!open) setDeleting(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{deleting}”?</AlertDialogTitle>
            <AlertDialogDescription>
              This cannot be undone; upload the CSV again to get it back. If an
              enabled policy still uses it, nothing is deleted and you are told
              which policy.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const name = deleting;
                setDeleting(undefined);
                if (name) void remove(name);
              }}
            >
              Delete dataset
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** A dataset row's ⋯ menu: Delete, after a confirmation. */
const DELETE_ONLY: readonly RowMenuItem<"delete">[] = [
  {
    id: "delete",
    label: "Delete…",
    danger: true,
    title: "Delete this dataset, after a confirmation.",
  },
];
