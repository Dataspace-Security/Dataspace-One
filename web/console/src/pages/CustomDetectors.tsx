import { useState } from "react";
import { api, type CustomDetector, type SessionInfo } from "../lib/api";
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
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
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
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
} from "../components/ui";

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
  // The detector whose Delete was chosen, while its confirm is open.
  const [deleting, setDeleting] = useState<CustomDetector | undefined>();
  const [sample, setSample] = useState("");
  const [tried, setTried] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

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
      const r = await api.tryCustomDetector({ ...requestFor(form), sample });
      setTried(tryResultText(r.matches, r.label));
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
    try {
      const saved = await api.putCustomDetector(requestFor(form));
      setResult(
        `Saved. Policies can use "${saved.id}"; it reaches the fleet with the next published bundle.`,
      );
      setForm(empty);
      setEditingSlug(undefined);
      setSlugTouched(false);
      setSample("");
      setTried(undefined);
      list.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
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

  return (
    <>
      <PageHead
        title="Your patterns"
        subtitle="Custom detectors for what your organisation calls sensitive: deal code names, internal ID formats, document markings."
      />

      {inactive ? (
        <div style={{ marginBottom: 12 }}>
          <Notice tone="warning">
            <Hint text="The server reports which content it can publish to devices, and without a key encryption key it signs no policy bundles and stores no dataset or fingerprint salts, so the features listed here never reach the fleet.">
              <span tabIndex={0}>{inactive}</span>
            </Hint>
          </Notice>
        </div>
      ) : null}
      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      {isAdmin ? (
        <form className="card" style={{ marginBottom: 20 }} onSubmit={save}>
          <h2 className="card-title">Define a detector</h2>
          <div className="inline-form" style={{ alignItems: "flex-end" }}>
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="cd-name">Name</label>
              <Input
                id="cd-name"
                value={form.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="Project Falcon (acquisition)"
                required
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="cd-slug">Id used in policies</label>
              <Input
                id="cd-slug"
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

          <div className="field">
            <label>Match on</label>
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
            <div className="field">
              <label htmlFor="cd-keywords">
                Keywords or phrases — one per line
              </label>
              <Textarea
                id="cd-keywords"
                rows={4}
                value={form.keywords}
                onChange={(e) => set("keywords", e.target.value)}
                placeholder={
                  "Project Falcon\nFALCON-DEAL\nBoard – strictly confidential"
                }
              />
              <p className="tile-note">
                Whole words, any capitalisation. "Falcon" does not match
                "falconry".
              </p>
            </div>
          ) : (
            <div className="field">
              <label htmlFor="cd-pattern">Pattern (regular expression)</label>
              <Input
                id="cd-pattern"
                className="input mono"
                value={form.pattern}
                onChange={(e) => set("pattern", e.target.value)}
                placeholder="\bCUST-\d{8}\b"
              />
              <p className="tile-note">
                For an ID format, such as an internal customer number. Checked
                when saved: a pattern that matches empty text is refused.
              </p>
            </div>
          )}

          <div className="inline-form" style={{ alignItems: "flex-end" }}>
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="cd-context">
                Words that usually appear nearby
              </label>
              <Input
                id="cd-context"
                value={form.context}
                onChange={(e) => set("context", e.target.value)}
                placeholder="customer, account"
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="cd-label">Label content as</label>
              <select
                id="cd-label"
                className="select"
                value={form.label}
                onChange={(e) =>
                  set("label", e.target.value as CustomDetectorForm["label"])
                }
              >
                <option value="">No change</option>
                <option value="CONFIDENTIAL">Confidential</option>
                <option value="RESTRICTED">Restricted</option>
              </select>
            </div>
          </div>
          <label className="checkbox" style={{ marginTop: 10 }}>
            <input
              type="checkbox"
              checked={form.requireContext}
              onChange={(e) => set("requireContext", e.target.checked)}
            />{" "}
            Only count a match when one of those words is nearby (for short or
            common-looking patterns)
          </label>

          <div className="field" style={{ marginTop: 14 }}>
            <label htmlFor="cd-sample">Try it on sample text</label>
            <Textarea
              id="cd-sample"
              rows={3}
              value={sample}
              onChange={(e) => {
                setSample(e.target.value);
                setTried(undefined);
              }}
              placeholder="Paste a paragraph this should (or should not) catch."
            />
          </div>
          {tried ? <Notice tone="success">{tried}</Notice> : null}

          <div className="billing-actions">
            <button
              type="button"
              className={buttonVariants({ variant: "outline" })}
              onClick={tryIt}
              disabled={busy || !sample.trim()}
            >
              Try it
            </button>
            <button
              className={buttonVariants({ variant: "default" })}
              type="submit"
              disabled={busy}
            >
              {busy ? "Saving…" : "Save detector"}
            </button>
          </div>
        </form>
      ) : (
        <p className="tile-note attention">
          Defining a detector requires an admin role.
        </p>
      )}

      {list.loading && !list.data ? (
        <Loading />
      ) : list.error ? (
        <Notice>{list.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>
          No custom detectors yet. The built-in detectors cover regulated
          identifiers; add one here for what only your organisation knows is
          sensitive.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Id</th>
                <th>Matches on</th>
                <th>Label</th>
                <th>On devices</th>
                <th>Updated</th>
                {isAdmin ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.slug}>
                  <td>{d.name}</td>
                  <td>
                    <code>{d.id}</code>
                  </td>
                  <td className="muted">
                    {d.pattern
                      ? "Pattern"
                      : `${d.keywords.length} keyword${d.keywords.length === 1 ? "" : "s"}`}
                  </td>
                  <td>{d.label || "—"}</td>
                  <td>
                    {d.rejected ? (
                      <Hint text="These devices said in their last heartbeat that they could not run this detector and run the rest without it; the reason is the most recent device's own error, often an agent too old for the pattern.">
                        <span tabIndex={0} className="text-tone-danger-fg">
                          {rejectionText(d.rejected)}
                        </span>
                      </Hint>
                    ) : (
                      <Hint text="No device's last heartbeat reported dropping this detector; agents too old to report drops are not counted.">
                        <span tabIndex={0} className="muted">
                          No rejections reported
                        </span>
                      </Hint>
                    )}
                  </td>
                  <td className="muted" title={absoluteTime(d.updated_at)}>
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
      )}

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
              It is removed from this list now, and devices stop running it
              from the next publish. If an enabled policy still uses it,
              nothing is deleted and you are told which policy.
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
    </>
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
