import { useState } from "react";
import {
  api,
  type PoliciesDocument,
  type PoliciesPlan,
  type PoliciesPlanChange,
} from "../lib/api";
import { Notice, Sheet } from "../components/ui";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/**
 * Policies as code from the console: download every policy as one JSON
 * document, and plan or apply one. The same two endpoints a pipeline uses
 * (GET /api/v1/policies/export, POST /api/v1/policies/import), so what a
 * person sees here is what a repository's CI would see.
 */

const ACTION_TONE: Record<PoliciesPlanChange["action"], string> = {
  create: "good",
  update: "warning",
  unchanged: "neutral",
  delete: "critical",
};

/** Downloads the export as a file. */
export async function downloadPolicies(): Promise<void> {
  const doc = await api.exportPolicies();
  const blob = new Blob([JSON.stringify(doc, null, 2) + "\n"], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `dssone-policies-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

/** Reads a document the way the server will, saying what is wrong early. */
export function parsePoliciesDocument(text: string): PoliciesDocument | string {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return "This is not JSON.";
  }
  const doc = v as Partial<PoliciesDocument>;
  if (!doc || typeof doc !== "object" || doc.kind !== "dssone.policies/v1")
    return 'This is not a policies document: its "kind" must be "dssone.policies/v1".';
  if (!Array.isArray(doc.policies))
    return 'The document has no "policies" list.';
  return { kind: doc.kind, policies: doc.policies };
}

export function ImportPoliciesSheet({
  onClose,
  onApplied,
}: {
  onClose: () => void;
  onApplied: () => void;
}) {
  const [text, setText] = useState("");
  const [prune, setPrune] = useState(false);
  const [plan, setPlan] = useState<PoliciesPlan | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"plan" | "apply" | undefined>();
  const [done, setDone] = useState(false);

  const parsed = text.trim() ? parsePoliciesDocument(text) : undefined;
  const changes = (plan?.changes ?? []).filter((c) => c.action !== "unchanged");
  const unchanged = (plan?.changes ?? []).length - changes.length;

  const run = async (mode: "plan" | "apply") => {
    if (!parsed || typeof parsed === "string") return;
    setBusy(mode);
    setError(undefined);
    try {
      const result = await api.importPolicies(parsed, mode, {
        prune,
        base: mode === "apply" ? plan?.base : undefined,
      });
      setPlan(result);
      if (mode === "apply") {
        setDone(true);
        onApplied();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not read the plan");
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <Sheet
      label="Import policies"
      panelClassName="triage-aside review-sheet sm:max-w-[640px] sm:w-[640px]"
      onClose={busy ? () => {} : onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span>Policies · as code</span>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={onClose}
            disabled={busy !== undefined}
          >
            Close
          </button>
        </div>
        <h2 className="card-title" style={{ margin: 0 }}>
          Import policies
        </h2>
      </div>

      <div className="triage-aside-body">
        <p className="tile-note" style={{ margin: 0 }}>
          A file from Export, edited or kept in a repository. Policies are
          matched by name; classifiers they name must already exist. Importing
          changes the policies here — nothing reaches a device until you
          publish.
        </p>
        {error ? <Notice>{error}</Notice> : null}
        {done ? (
          <Notice tone="success">
            Applied. The changes now show as unpublished — review and publish
            them when ready.
          </Notice>
        ) : null}

        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="policy-code-file">Policies file (.json)</label>
          <Input
            id="policy-code-file"
            type="file"
            accept=".json,application/json"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (f) {
                setText(await f.text());
                setPlan(undefined);
                setDone(false);
              }
            }}
          />
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="policy-code-text">…or paste it</label>
          <Textarea
            id="policy-code-text"
            className="code-input"
            rows={8}
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              setPlan(undefined);
              setDone(false);
            }}
            placeholder='{ "kind": "dssone.policies/v1", "policies": [ … ] }'
          />
        </div>
        {typeof parsed === "string" ? (
          <Notice tone="warning">{parsed}</Notice>
        ) : null}
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={prune}
            onChange={(e) => {
              setPrune(e.target.checked);
              setPlan(undefined);
            }}
          />
          Delete policies this file does not list
        </label>

        {plan ? (
          <section>
            <h3 className="card-title">
              {plan.valid
                ? changes.length
                  ? `${changes.length} ${changes.length === 1 ? "change" : "changes"}`
                  : "Nothing to change"
                : "This file cannot be applied"}
              {unchanged ? (
                <span className="muted"> · {unchanged} unchanged</span>
              ) : null}
            </h3>
            <ul className="change-list">
              {(plan.changes ?? [])
                .filter((c) => c.action !== "unchanged" || c.error)
                .map((c) => (
                  <li key={`${c.action}-${c.name}`} className="change-row">
                    <div className="change-row-head">
                      <Badge
                        className="badge"
                        data-tone={c.error ? "critical" : ACTION_TONE[c.action]}
                      >
                        <span className="badge-dot" aria-hidden="true" />
                        {c.error ? "Error" : c.action}
                      </Badge>
                      <strong>{c.name}</strong>
                      {c.fields?.length ? (
                        <span className="muted">{c.fields.join(", ")}</span>
                      ) : null}
                    </div>
                    {c.error ? (
                      <div className="tile-note attention">{c.error}</div>
                    ) : null}
                  </li>
                ))}
            </ul>
          </section>
        ) : null}

        <details className="code-help">
          <summary>From a pipeline</summary>
          <p className="tile-note">
            With a service-account key that has the policies scope:
          </p>
          <pre className="secret command">
            {`curl -s -H "Authorization: Bearer $DSSONE_KEY" \\
  ${location.origin}/api/v1/policies/export > policies.json

curl -s -H "Authorization: Bearer $DSSONE_KEY" \\
  -d @policies.json "${location.origin}/api/v1/policies/import?mode=plan"`}
          </pre>
        </details>
      </div>

      <div className="triage-aside-foot">
        <div className="triage-actions">
          <button
            type="button"
            className={buttonVariants({ variant: "outline" })}
            onClick={() => run("plan")}
            disabled={
              !parsed || typeof parsed === "string" || busy !== undefined
            }
          >
            {busy === "plan" ? "Planning…" : "Plan"}
          </button>
          <button
            type="button"
            className={buttonVariants({ variant: "default" })}
            onClick={() => run("apply")}
            disabled={
              !plan ||
              !plan.valid ||
              changes.length === 0 ||
              done ||
              busy !== undefined
            }
          >
            {busy === "apply"
              ? "Applying…"
              : `Apply ${changes.length || ""} ${changes.length === 1 ? "change" : "changes"}`.replace(
                  /\s+/g,
                  " ",
                )}
          </button>
        </div>
      </div>
    </Sheet>
  );
}
