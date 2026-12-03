import { useState } from "react";
import { motion } from "motion/react";
import {
  Clock,
  FileText,
  FingerprintPattern,
  HardDrive,
  Layers,
  Upload,
} from "lucide-react";
import { api, type FingerprintSummary, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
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
import { Notice } from "../components/ui";
import { RowMenu, type RowMenuItem } from "../components/RowMenu";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  FieldLabel,
  FieldNote,
  FootNote,
  SectionCard,
  TD,
  TH,
  TR,
  TableCard,
} from "./protectParts";

/**
 * Document fingerprints.
 *
 * Datasets.tsx's own page, for the other exact-content match: recognising a
 * specific document -- or an excerpt of one -- by its own content rather
 * than anything shaped like a regulated identifier. The same privacy claim
 * applies and is stated the same way: the document is read, shingled into a
 * filter, and discarded. There is nothing here to download back.
 */
export function Fingerprints({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const fingerprints = useAsync(() => api.fingerprints(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  // The fingerprint whose Delete was chosen, while its confirm is open.
  const [deleting, setDeleting] = useState<string | undefined>();
  // The name as typed, so its rule and a clash with a saved fingerprint are
  // said beside the field as you type, not in a browser bubble on submit
  // (L7).
  const [name, setName] = useState("");
  const [nameTouched, setNameTouched] = useState(false);
  // An upload whose name is already taken, while its replace confirm is open.
  const [replacing, setReplacing] = useState<
    { name: string; file: File; form: HTMLFormElement } | undefined
  >();
  const stagger = useStaggerContainer();

  const isAdmin = session.role === "owner" || session.role === "admin";
  const nameProblem = fingerprintNameProblem(name.trim());
  const taken = (fingerprints.data ?? []).some((f) => f.name === name.trim());

  const upload = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Captured before the await: React 19 nulls currentTarget once the
    // handler yields, and reading it afterwards throws on a request that
    // succeeded.
    const form = event.currentTarget;
    const typed = name.trim();
    const input = form.elements.namedItem("file");
    const file =
      input instanceof HTMLInputElement ? input.files?.[0] : undefined;

    setNameTouched(true);
    if (fingerprintNameProblem(typed)) {
      window.document.getElementById("fingerprint-name")?.focus();
      return;
    }
    if (!(file instanceof File) || file.size === 0) {
      setError("Choose a document to fingerprint.");
      return;
    }
    // Re-using a name replaces that fingerprint: ask first, never silently.
    if ((fingerprints.data ?? []).some((f) => f.name === typed)) {
      setReplacing({ name: typed, file, form });
      return;
    }
    await send(typed, file, form);
  };

  const send = async (name: string, file: File, form: HTMLFormElement) => {
    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      // Streamed as the request body rather than read into a string here:
      // the browser should not hold the document's text any longer than the
      // server does.
      const summary = await api.uploadFingerprint(name, file);
      setResult(
        `Indexed ${summary.shingles.toLocaleString()} shingles ` +
          `(${Math.round(summary.size_bytes / 1024)} KB index)` +
          (summary.kind
            ? ` from the ${summary.kind.toUpperCase()}'s text`
            : "") +
          "." +
          (summary.truncated
            ? " The document was longer than the 8 MB limit, so only its first part was fingerprinted."
            : ""),
      );
      form.reset();
      setName("");
      setNameTouched(false);
      fingerprints.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not fingerprint the file",
      );
    } finally {
      setBusy(false);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteFingerprint(name);
      fingerprints.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = fingerprints.data ?? [];
  const loading = fingerprints.loading && !fingerprints.data;
  const shingles = rows.reduce((n, f) => n + f.shingles, 0);
  const kb = rows.reduce((n, f) => n + Math.round(f.size_bytes / 1024), 0);
  const newest = rows.reduce<string | undefined>(
    (m, f) => (!m || f.updated_at > m ? f.updated_at : m),
    undefined,
  );

  const cells: StatCell[] = [
    {
      key: "documents",
      icon: <FingerprintPattern aria-hidden="true" />,
      tileTone: "indigo",
      value: rows.length,
      label:
        rows.length === 1
          ? "document fingerprinted"
          : "documents fingerprinted",
    },
    {
      key: "shingles",
      icon: <Layers aria-hidden="true" />,
      tileTone: "sky",
      value: shingles,
      label: "shingles indexed",
      hint: "Overlapping word sequences from the reference documents, hashed; a file matches when enough of one document's shingles are found in it.",
    },
    {
      key: "size",
      icon: <HardDrive aria-hidden="true" />,
      tileTone: "emerald",
      value: kb,
      unit: "KB",
      label: "of index kept",
      hint: "The filters are all that is kept; the documents themselves are discarded.",
    },
    {
      key: "updated",
      icon: <Clock aria-hidden="true" />,
      tileTone: "orange",
      valueLabel: newest ? relativeTime(newest) : "—",
      label: "last updated",
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Your documents"
          description="Document fingerprints: recognise a specific document, or an excerpt of one, by its own content."
        />
      </motion.div>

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
          description="The document is read, hashed into a filter and discarded."
        >
          <div className="flex flex-col gap-2 text-[13px] text-foreground-secondary">
            <p>
              The document is broken into overlapping word shingles, hashed into
              a filter, and discarded. It is never written to disk, never
              stored, and never logged — what is kept is a filter and a shingle
              count. There is therefore nothing to download back, and a leaked
              database backup contains none of it.
            </p>
            <p>
              A file matches when enough of the reference document's own
              shingles are found in it — reformatting, added headers, and
              surrounding text do not defeat the match, and neither does only
              part of the document being present. A long document also keeps
              hashes of its passages, at most 2,048 of them, spread through
              the file. Two of those passages copied into something else
              match, even when that is far less than half the document. One
              passage does not. Nothing past the 8 MB cap is indexed or read.
            </p>
          </div>

          {isAdmin ? (
            <form
              className="mt-4 flex flex-wrap items-start gap-3 border-t border-border pt-4"
              onSubmit={upload}
              noValidate
            >
              <div className="min-w-48">
                <FieldLabel htmlFor="fingerprint-name">Name</FieldLabel>
                <Input
                  id="fingerprint-name"
                  name="name"
                  placeholder="merger-memo"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  onBlur={() => setNameTouched(name !== "")}
                  aria-invalid={nameTouched && !!nameProblem}
                  aria-describedby="fingerprint-name-note"
                />
                <span id="fingerprint-name-note">
                  {nameTouched && nameProblem ? (
                    <FieldNote attention role="alert">
                      {nameProblem}
                    </FieldNote>
                  ) : taken ? (
                    <FieldNote attention>
                      “{name.trim()}” already exists; indexing replaces it,
                      after a confirm.
                    </FieldNote>
                  ) : (
                    <FieldNote>
                      Lower-case letters, digits, hyphens and underscores; 2 to
                      63 characters. Policies use this name.
                    </FieldNote>
                  )}
                </span>
              </div>
              <div className="min-w-64 flex-1">
                <FieldLabel htmlFor="fingerprint-file">
                  Reference document (Word, Excel, PowerPoint, PDF, OpenDocument
                  or plain text)
                </FieldLabel>
                <Input
                  id="fingerprint-file"
                  name="file"
                  type="file"
                  accept=".txt,.md,.csv,.docx,.xlsx,.pptx,.odt,.ods,.odp,.pdf,text/plain"
                  required
                />
              </div>
              <InfoTooltip text="Reads the document, keeps its fingerprint and discards the file. Policies can use it from the next publish.">
                <Button type="submit" disabled={busy} className="mt-[22px]">
                  <Upload aria-hidden="true" />
                  {busy ? "Indexing…" : "Index"}
                </Button>
              </InfoTooltip>
            </form>
          ) : (
            <p className="mt-3 text-[13px] text-tone-warning-fg">
              Uploading a fingerprint requires an admin role.
            </p>
          )}
        </SectionCard>
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        {loading ? (
          <BlockSkeleton label="Loading fingerprints" rows={4} />
        ) : fingerprints.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="fingerprints"
              onRetry={fingerprints.reload}
              hint={fingerprints.error}
            />
          </div>
        ) : (
          <TableCard
            footer={
              rows.length > 0 ? (
                <span>
                  {rows.length} {rows.length === 1 ? "document" : "documents"}
                </span>
              ) : undefined
            }
          >
            {rows.length === 0 ? (
              <EmptyState
                title="No documents fingerprinted."
                hint={
                  'Policies can still match on detectors and datasets; fingerprinting adds "and it is one of our own known-sensitive documents".'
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
                      <th scope="col" className={`${TH} text-right`}>
                        Shingles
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
                    {rows.map((f: FingerprintSummary) => (
                      <tr key={f.id} className={TR}>
                        <td className={TD}>
                          <div className="flex items-center gap-2.5">
                            <IconTile
                              tone="indigo"
                              size="sm"
                              className="size-8 rounded-[9px]"
                            >
                              <FingerprintPattern aria-hidden="true" />
                            </IconTile>
                            <code className="font-mono text-[12.5px] text-foreground">
                              {f.name}
                            </code>
                          </div>
                        </td>
                        <td className={`${TD} text-right tabular-nums`}>
                          {f.shingles.toLocaleString()}
                        </td>
                        <td className={`${TD} text-right tabular-nums`}>
                          {Math.round(f.size_bytes / 1024).toLocaleString()} KB
                        </td>
                        <td
                          className={`${TD} text-[13px] text-foreground-secondary`}
                          title={absoluteTime(f.updated_at)}
                        >
                          {relativeTime(f.updated_at)}
                        </td>
                        {isAdmin ? (
                          <RowMenu
                            subject={f.name}
                            items={DELETE_ONLY}
                            onAction={() => setDeleting(f.name)}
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
          Re-uploading under the same name replaces the fingerprint. A file that
          already matched keeps its label; only later scans stop matching this
          name.
        </FootNote>
      </motion.div>

      <AlertDialog
        open={!!replacing}
        onOpenChange={(open) => {
          if (!open) setReplacing(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Replace “{replacing?.name}”?</AlertDialogTitle>
            <AlertDialogDescription>
              A fingerprint with this name already exists. Indexing this
              document replaces it, and the old one cannot be brought back
              without its document. Policies that name it match the new document
              from the next publish; files already labelled keep their label.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const r = replacing;
                setReplacing(undefined);
                if (r) void send(r.name, r.file, r.form);
              }}
            >
              Replace fingerprint
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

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
              This cannot be undone; upload the document again to get it back.
              If an enabled policy still uses it, nothing is deleted and you are
              told which policy.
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
              Delete fingerprint
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** Why a fingerprint name is refused, or undefined when it is fine: the
 *  server's own rule, [a-z0-9][a-z0-9_-]{1,62}. */
export function fingerprintNameProblem(name: string): string | undefined {
  if (!name) return "Give the fingerprint a name.";
  if (/[A-Z]/.test(name))
    return "Use lower-case letters only, for example merger-memo.";
  if (!/^[a-z0-9]/.test(name)) return "Start with a letter or a digit.";
  if (!/^[a-z0-9_-]*$/.test(name))
    return "Only letters, digits, hyphens and underscores; no spaces.";
  if (name.length < 2) return "At least 2 characters.";
  if (name.length > 63) return "At most 63 characters.";
  return undefined;
}

/** A fingerprint row's ⋯ menu: Delete, after a confirmation. */
const DELETE_ONLY: readonly RowMenuItem<"delete">[] = [
  {
    id: "delete",
    label: "Delete…",
    danger: true,
    title: "Delete this fingerprint, after a confirmation.",
  },
];
