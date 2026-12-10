import { useState } from "react";
import { motion } from "motion/react";
import {
  CircleAlert,
  FlaskConical,
  ListChecks,
  Regex,
  Save,
  ScanText,
} from "lucide-react";
import {
  api,
  ApiError,
  type CustomDetector,
  type SessionInfo,
} from "../lib/api";
import {
  contentFeaturesLine,
  rejectionText,
  requestFor,
  slugFromName,
  tryResultText,
  type CustomDetectorForm,
} from "../lib/customDetectors";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Hint } from "@/components/ui/hint";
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
import { RowMenu, type RowMenuItem } from "../components/RowMenu";
import { Notice, Segmented } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  FieldLabel,
  FieldNote,
  SectionCard,
  TD,
  TH,
  TR,
  TableCard,
} from "./protectParts";

/**
 * Custom detectors: what an organisation calls sensitive that no vendor
 * could ship -- deal code names, internal customer-ID formats, a document
 * marking. Each is a keyword list or a pattern, shipped to the fleet in the
 * next published bundle and usable in any policy as "custom_<id>".
 */
export function CustomDetectors({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.customDetectorsWithStatus(), [], {
    onUnauthenticated,
  });
  const isAdmin = session.role === "owner" || session.role === "admin";

  const empty: CustomDetectorForm = {
    name: "",
    slug: "",
    mode: "keywords",
    keywords: "",
    pattern: "",
    context: "",
    requireContext: false,
    label: "",
  };
  const [form, setForm] = useState<CustomDetectorForm>(empty);
  const [slugTouched, setSlugTouched] = useState(false);
  // The slug of the detector opened with Edit, which is the only one a save may overwrite.
  const [editingSlug, setEditingSlug] = useState<string | undefined>();
  // Its updated_at when opened: the save sends it, so a save after someone
  // else's in another tab is refused instead of overwriting theirs (L8).
  const [editingUpdatedAt, setEditingUpdatedAt] = useState<
    string | undefined
  >();
  // The detector whose Delete was chosen, while its confirm is open.
  const [deleting, setDeleting] = useState<CustomDetector | undefined>();
  const [sample, setSample] = useState("");
  const [tried, setTried] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const stagger = useStaggerContainer();

  const set = <K extends keyof CustomDetectorForm>(
    key: K,
    value: CustomDetectorForm[K],
  ) => {
    setForm((f) => {
      const next = { ...f, [key]: value };
      if (key === "name" && !slugTouched)
        next.slug = slugFromName(String(value));
      return next;
    });
    setTried(undefined);
  };

  const tryIt = async () => {
    setError(undefined);
    setTried(undefined);
    try {
      const req = requestFor(form);
      const r = await api.tryCustomDetector({ ...req, sample });
      setTried(tryResultText(r.matches, r.label, sample, req));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not try it");
    }
  };

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(undefined);
    setResult(undefined);
    // Create and edit share one upsert on the server, so a new detector given
    // an id that is already in use silently replaced the old one -- and every
    // policy naming it started matching different content. Only a detector
    // opened with Edit may overwrite its own id.
    if (
      editingSlug !== form.slug &&
      (list.data?.detectors ?? []).some((d) => d.slug === form.slug)
    ) {
      setError(
        `A detector with the id "${form.slug}" already exists. Open it with Edit to change it, or choose another id.`,
      );
      return;
    }
    setBusy(true);
    // The server enforces the same rule: a new detector (or an edited one
    // given a new id) is a create, refused if the id is taken; saving the
    // detector opened with Edit carries the version it was read at.
    const editingSame =
      editingSlug !== undefined && editingSlug === form.slug.trim();
    try {
      const saved = await api.putCustomDetector({
        ...requestFor(form),
        ...(editingSame && editingUpdatedAt
          ? { expected_updated_at: editingUpdatedAt }
          : { create: true }),
      });
      setResult(
        `Saved. Policies can use "${saved.id}"; it reaches the fleet with the next published bundle.`,
      );
      setForm(empty);
      setEditingSlug(undefined);
      setEditingUpdatedAt(undefined);
      setSlugTouched(false);
      setSample("");
      setTried(undefined);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
      // Someone else saved or deleted it: show the list as it is now. The
      // form keeps what was typed, so it can be copied into a fresh edit.
      if (
        err instanceof ApiError &&
        (err.code === "custom_detector_stale" ||
          err.code === "custom_detector_exists" ||
          err.status === 404)
      ) {
        setEditingSlug(undefined);
        setEditingUpdatedAt(undefined);
        list.reload();
      }
    } finally {
      setBusy(false);
    }
  };

  const edit = (d: CustomDetector) => {
    setForm({
      name: d.name,
      slug: d.slug,
      mode: d.pattern ? "pattern" : "keywords",
      keywords: d.keywords.join("\n"),
      pattern: d.pattern,
      context: d.context.join(", "),
      requireContext: d.require_context,
      label: d.label,
    });
    setSlugTouched(true);
    setEditingSlug(d.slug);
    setEditingUpdatedAt(d.updated_at);
    setTried(undefined);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const remove = async (slug: string) => {
    setError(undefined);
    try {
      await api.deleteCustomDetector(slug);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = list.data?.detectors ?? [];
  const inactive = contentFeaturesLine(list.data?.contentFeatures);
  const loading = list.loading && !list.data;
  const patterns = rows.filter((d) => d.pattern).length;
  const rejected = rows.filter((d) => d.rejected).length;

  const cells: StatCell[] = [
    {
      key: "detectors",
      icon: <ScanText aria-hidden="true" />,
      tileTone: "indigo",
      value: rows.length,
      label: rows.length === 1 ? "custom detector" : "custom detectors",
    },
    {
      key: "keywords",
      icon: <ListChecks aria-hidden="true" />,
      tileTone: "sky",
      value: rows.length - patterns,
      label: "match on keywords",
    },
    {
      key: "patterns",
      icon: <Regex aria-hidden="true" />,
      tileTone: "emerald",
      value: patterns,
      label: "match on a pattern",
    },
    {
      key: "rejected",
      icon: <CircleAlert aria-hidden="true" />,
      tileTone: "orange",
      value: rejected,
      label: "rejected on devices",
      hint: "Detectors that at least one device said, in its last heartbeat, it could not run; agents too old to report drops are not counted.",
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Your patterns"
          description="Custom detectors for what your organisation calls sensitive: deal code names, internal ID formats, document markings."
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {inactive ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="warning">
            <Hint text="The server reports which content it can publish to devices, and without a key encryption key it signs no policy bundles and stores no dataset or fingerprint salts, so the features listed here never reach the fleet.">
              <span tabIndex={0}>{inactive}</span>
            </Hint>
          </Notice>
        </motion.div>
      ) : null}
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
        {isAdmin ? (
          <SectionCard
            title="Define a detector"
            description="Keywords or a pattern. It reaches the fleet with the next published bundle and policies name it by its id."
            icon={
              <IconTile tone="sky">
                <ScanText aria-hidden="true" />
              </IconTile>
            }
          >
            <form className="flex flex-col gap-4" onSubmit={save}>
              <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,16rem)]">
                <div>
                  <FieldLabel htmlFor="cd-name">Name</FieldLabel>
                  <Input
                    id="cd-name"
                    value={form.name}
                    onChange={(e) => set("name", e.target.value)}
                    placeholder="Project Falcon (acquisition)"
                    required
                  />
                </div>
                <div>
                  <FieldLabel htmlFor="cd-slug">Id used in policies</FieldLabel>
                  {/* Policies and the list name it custom_<id>: the prefix
                      is shown fixed in front of the field, so the form and
                      the list say the same id (L8). */}
                  <div className="flex items-stretch">
                    <span
                      className="inline-flex items-center rounded-l-md border border-r-0 border-input bg-muted px-2 font-mono text-[13px] text-foreground-secondary"
                      title="Every custom detector's id starts with custom_; policies and the list use the full id."
                    >
                      custom_
                    </span>
                    <Input
                      id="cd-slug"
                      className="rounded-l-none font-mono"
                      value={form.slug}
                      onChange={(e) => {
                        setSlugTouched(true);
                        set("slug", e.target.value);
                      }}
                      placeholder="project_falcon"
                      required
                    />
                  </div>
                </div>
              </div>

              <div>
                <span className="mb-1 block text-[13px] font-medium text-foreground">
                  Match on
                </span>
                <Segmented
                  value={form.mode}
                  onChange={(v) => set("mode", v)}
                  label="Match on"
                  options={[
                    { value: "keywords", label: "Keywords" },
                    { value: "pattern", label: "Pattern" },
                  ]}
                />
              </div>

              {form.mode === "keywords" ? (
                <div>
                  <FieldLabel htmlFor="cd-keywords">
                    Keywords or phrases — one per line
                  </FieldLabel>
                  <Textarea
                    id="cd-keywords"
                    rows={4}
                    value={form.keywords}
                    onChange={(e) => set("keywords", e.target.value)}
                    placeholder={
                      "Project Falcon\nFALCON-DEAL\nBoard – strictly confidential"
                    }
                  />
                  <FieldNote>
                    Whole words, any capitalisation. "Falcon" does not match
                    "falconry".
                  </FieldNote>
                </div>
              ) : (
                <div>
                  <FieldLabel htmlFor="cd-pattern">
                    Pattern (regular expression)
                  </FieldLabel>
                  <Input
                    id="cd-pattern"
                    className="font-mono"
                    value={form.pattern}
                    onChange={(e) => set("pattern", e.target.value)}
                    placeholder="\bCUST-\d{8}\b"
                  />
                  <FieldNote>
                    For an ID format, such as an internal customer number.
                    Checked when saved: a pattern that matches empty text is
                    refused.
                  </FieldNote>
                </div>
              )}

              <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,16rem)]">
                <div>
                  <FieldLabel htmlFor="cd-context">
                    Words that usually appear nearby
                  </FieldLabel>
                  <Input
                    id="cd-context"
                    value={form.context}
                    onChange={(e) => set("context", e.target.value)}
                    placeholder="customer, account"
                  />
                </div>
                <div>
                  <FieldLabel htmlFor="cd-label">Label content as</FieldLabel>
                  <Select
                    value={form.label || "__none__"}
                    onValueChange={(v) =>
                      set(
                        "label",
                        (v === "__none__"
                          ? ""
                          : v) as CustomDetectorForm["label"],
                      )
                    }
                  >
                    <SelectTrigger id="cd-label" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__none__">No change</SelectItem>
                      <SelectItem value="CONFIDENTIAL">Confidential</SelectItem>
                      <SelectItem value="RESTRICTED">Restricted</SelectItem>
                      <SelectItem value="HIGHLY_RESTRICTED">
                        Highly restricted
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <label className="flex items-start gap-2 text-[13px] text-foreground">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-[var(--primary)]"
                  checked={form.requireContext}
                  onChange={(e) => set("requireContext", e.target.checked)}
                />
                Only count a match when one of those words is nearby (for short
                or common-looking patterns)
              </label>

              <div className="grid overflow-hidden rounded-[10px] border border-border md:grid-cols-2">
                <div className="p-4">
                  <FieldLabel htmlFor="cd-sample">
                    Try it on sample text
                  </FieldLabel>
                  <Textarea
                    id="cd-sample"
                    rows={3}
                    className="font-mono"
                    value={sample}
                    onChange={(e) => {
                      setSample(e.target.value);
                      setTried(undefined);
                    }}
                    placeholder="Paste a paragraph this should (or should not) catch."
                  />
                </div>
                <div className="flex flex-col gap-2 border-t border-border bg-[color-mix(in_srgb,var(--muted)_35%,var(--card))] p-4 md:border-t-0 md:border-l">
                  <span className="text-[12.5px] font-medium text-foreground-secondary">
                    Result
                  </span>
                  {tried ? (
                    <Notice tone="success">{tried}</Notice>
                  ) : (
                    <p className="text-[13px] text-foreground-secondary">
                      Run a try to see matches here. The sample is not saved.
                    </p>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap gap-2">
                <InfoTooltip text="Runs this draft against the sample text on the server; nothing is saved.">
                  <Button
                    type="button"
                    intent="approve"
                    onClick={tryIt}
                    disabled={busy || !sample.trim()}
                  >
                    <FlaskConical aria-hidden="true" />
                    Try it
                  </Button>
                </InfoTooltip>
                <Button type="submit" disabled={busy}>
                  <Save aria-hidden="true" />
                  {busy ? "Saving…" : "Save detector"}
                </Button>
              </div>
            </form>
          </SectionCard>
        ) : (
          <p className="text-[13px] text-tone-warning-fg">
            Defining a detector requires an admin role.
          </p>
        )}
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        {loading ? (
          <BlockSkeleton label="Loading custom detectors" rows={4} />
        ) : list.error ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="custom detectors"
              onRetry={list.reload}
              hint={list.error}
            />
          </div>
        ) : rows.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No custom detectors yet."
              hint="The built-in detectors cover regulated identifiers; add one here for what only your organisation knows is sensitive."
            />
          </div>
        ) : (
          <TableCard
            footer={
              <span>
                {rows.length} {rows.length === 1 ? "detector" : "detectors"}
              </span>
            }
          >
            <div className="max-w-full overflow-x-auto">
              <table className="w-full border-collapse text-sm">
                <thead>
                  <tr className="bg-head">
                    <th scope="col" className={TH}>
                      Name
                    </th>
                    <th scope="col" className={TH}>
                      Id
                    </th>
                    <th scope="col" className={TH}>
                      Matches on
                    </th>
                    <th scope="col" className={TH}>
                      Label
                    </th>
                    <th scope="col" className={TH}>
                      On devices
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
                  {rows.map((d) => (
                    <tr key={d.slug} className={TR}>
                      <td className={`${TD} font-semibold text-foreground`}>
                        {d.name}
                      </td>
                      <td className={TD}>
                        <code className="font-mono text-[12.5px]">{d.id}</code>
                      </td>
                      <td
                        className={`${TD} text-[13px] text-foreground-secondary`}
                      >
                        {d.pattern
                          ? "Pattern"
                          : `${d.keywords.length} keyword${d.keywords.length === 1 ? "" : "s"}`}
                      </td>
                      <td className={`${TD} text-[13px]`}>{d.label || "—"}</td>
                      <td className={`${TD} text-[13px]`}>
                        {d.rejected ? (
                          <Hint text="These devices said in their last heartbeat that they could not run this detector and run the rest without it; the reason is the most recent device's own error, often an agent too old for the pattern.">
                            <span tabIndex={0} className="text-tone-danger-fg">
                              {rejectionText(d.rejected)}
                            </span>
                          </Hint>
                        ) : (
                          <Hint text="No device's last heartbeat reported dropping this detector; agents too old to report drops are not counted.">
                            <span
                              tabIndex={0}
                              className="text-foreground-secondary"
                            >
                              No rejections reported
                            </span>
                          </Hint>
                        )}
                      </td>
                      <td
                        className={`${TD} text-[13px] text-foreground-secondary`}
                        title={absoluteTime(d.updated_at)}
                      >
                        {relativeTime(d.updated_at)}
                      </td>
                      {isAdmin ? (
                        // Edit and Delete behind the row's ⋯ (theme §4): the
                        // filled red is only in the confirm.
                        <RowMenu
                          subject={d.name}
                          items={DETECTOR_ACTIONS}
                          onAction={(id) =>
                            id === "edit" ? edit(d) : setDeleting(d)
                          }
                        />
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </TableCard>
        )}
      </motion.div>

      <AlertDialog
        open={!!deleting}
        onOpenChange={(open) => {
          if (!open) setDeleting(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{deleting?.name}”?</AlertDialogTitle>
            <AlertDialogDescription>
              It is removed from this list now, and devices stop running it from
              the next publish. If an enabled policy still uses it, nothing is
              deleted and you are told which policy.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (deleting) void remove(deleting.slug);
                setDeleting(undefined);
              }}
            >
              Delete detector
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** A detector row's ⋯ menu: Edit, then Delete behind a rule. */
const DETECTOR_ACTIONS: readonly RowMenuItem<"edit" | "delete">[] = [
  {
    id: "edit",
    label: "Edit",
    title: "Open this detector in the form above to change it.",
  },
  {
    id: "delete",
    label: "Delete…",
    danger: true,
    dividerBefore: true,
    title: "Delete this detector, after a confirmation.",
  },
];
