import { useState } from "react";
import {
  api,
  type PoliciesDocument,
  type PoliciesPlan,
  type PoliciesPlanChange,
} from "../lib/api";
import { ChevronRight, ClipboardList, Upload, X } from "lucide-react";
import { Notice } from "../components/ui";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "@/components/ui/sheet";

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
      open
      onOpenChange={(open) => {
        // Escape and the scrim close it, except while a plan or apply runs.
        if (!open && !busy) onClose();
      }}
    >
      <SheetContent
        side="right"
        showCloseButton={false}
        aria-label="Import policies"
        className="w-full gap-0 bg-card p-0 sm:m-2 sm:h-[calc(100%-16px)] sm:w-[640px] sm:max-w-[min(640px,calc(100vw-16px))] sm:rounded-[14px] sm:border sm:border-border"
      >
        <div className="flex items-start gap-3 border-b border-border px-5 pb-4 pt-4">
          <span
            aria-hidden="true"
            className="inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-(--tile-indigo-bg) text-(--tile-indigo-fg) [&_svg]:size-5"
          >
            <Upload />
          </span>
          <div className="min-w-0 flex-1">
            <p className="m-0 text-xs text-foreground-secondary">
              Policies · as code
            </p>
            <SheetTitle className="m-0 text-lg font-semibold tracking-tight">
              Import policies
            </SheetTitle>
            <SheetDescription className="sr-only">
              Plan or apply a policies document exported from this console.
            </SheetDescription>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={onClose}
            disabled={busy !== undefined}
          >
            <X aria-hidden="true" />
            Close
          </Button>
        </div>

        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-5 py-4">
          <p className="m-0 text-[13px] leading-normal text-foreground-secondary">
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

          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="policy-code-file"
              className="text-[13px] font-medium"
            >
              Policies file (.json)
            </label>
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
          <div className="flex flex-col gap-1.5">
            <label
              htmlFor="policy-code-text"
              className="text-[13px] font-medium"
            >
              …or paste it
            </label>
            <Textarea
              id="policy-code-text"
              className="font-mono text-xs"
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
          <label className="flex items-start gap-2.5 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 size-4 shrink-0 accent-primary"
              checked={prune}
              onChange={(e) => {
                setPrune(e.target.checked);
                setPlan(undefined);
              }}
            />
            Delete policies this file does not list
          </label>

          {plan ? (
            <section className="flex flex-col gap-2.5 border-t border-border pt-4">
              <h3 className="m-0 text-[15px] font-semibold">
                {plan.valid
                  ? changes.length
                    ? `${changes.length} ${changes.length === 1 ? "change" : "changes"}`
                    : "Nothing to change"
                  : "This file cannot be applied"}
                {unchanged ? (
                  <span className="font-normal text-foreground-secondary">
                    {" "}
                    · {unchanged} unchanged
                  </span>
                ) : null}
              </h3>
              <ul className="m-0 list-none rounded-[10px] border border-border p-0 empty:hidden">
                {(plan.changes ?? [])
                  .filter((c) => c.action !== "unchanged" || c.error)
                  .map((c) => (
                    <li
                      key={`${c.action}-${c.name}`}
                      className="border-t border-border px-3.5 py-2.5 first:border-t-0"
                    >
                      <div className="flex flex-wrap items-center gap-2 text-[13px]">
                        <StatusChip
                          variant="tint"
                          tone={statusToneOf(
                            c.error ? "critical" : ACTION_TONE[c.action],
                          )}
                        >
                          {c.error ? "Error" : c.action}
                        </StatusChip>
                        <strong className="font-semibold">{c.name}</strong>
                        {c.fields?.length ? (
                          <span className="text-foreground-secondary">
                            {c.fields.join(", ")}
                          </span>
                        ) : null}
                      </div>
                      {c.error ? (
                        <div className="mt-1 text-[12.5px] font-medium text-tone-danger-fg">
                          {c.error}
                        </div>
                      ) : null}
                    </li>
                  ))}
              </ul>
            </section>
          ) : null}

          <details className="group rounded-[10px] border border-border">
            <summary className="flex cursor-pointer list-none items-center gap-2 px-3.5 py-2.5 text-[13px] font-semibold hover:bg-muted/40 [&::-webkit-details-marker]:hidden">
              <ChevronRight
                aria-hidden="true"
                className="size-4 text-foreground-secondary transition-transform group-open:rotate-90"
              />
              From a pipeline
            </summary>
            <div className="flex flex-col gap-2 border-t border-border px-3.5 py-3">
              <p className="m-0 text-[12.5px] text-foreground-secondary">
                With a service-account key that has the policies scope:
              </p>
              <pre className="m-0 overflow-x-auto rounded-[10px] border border-border bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                {`curl -s -H "Authorization: Bearer $DSSONE_KEY" \\
  ${location.origin}/api/v1/policies/export > policies.json

curl -s -H "Authorization: Bearer $DSSONE_KEY" \\
  -d @policies.json "${location.origin}/api/v1/policies/import?mode=plan"`}
              </pre>
            </div>
          </details>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-t border-border px-5 py-3.5">
          <Button
            type="button"
            intent="refresh"
            onClick={() => run("plan")}
            disabled={
              !parsed || typeof parsed === "string" || busy !== undefined
            }
          >
            <ClipboardList aria-hidden="true" />
            {busy === "plan" ? "Planning…" : "Plan"}
          </Button>
          <Button
            type="button"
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
          </Button>
        </div>
      </SheetContent>
    </Sheet>
  );
}
