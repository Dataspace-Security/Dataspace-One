import { useState } from "react";
import { History, RotateCcw } from "lucide-react";
import { absoluteTime, relativeTime } from "../lib/format";
import { lineDiff } from "../lib/protection";
import {
  SHELL_LABEL,
  TIER_LABEL,
  scriptsApi,
  type Script,
  type ScriptVersion,
} from "../lib/scripts";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { cn } from "@/lib/utils";

/**
 * A script's versions, newest first, each with who saved it, when, its note,
 * and what changed from the version before it (tier, shell, timeout and a
 * line diff of the body and the fix). Restoring an older version saves it
 * again as a new version, so nothing in the history is rewritten.
 */
export function ScriptVersionsSheet({
  script,
  canWrite,
  onClose,
  onRestored,
}: {
  script: Script;
  canWrite: boolean;
  onClose: () => void;
  onRestored: (text: string) => void;
}) {
  const detail = useAsync(() => scriptsApi.get(script.id), [script.id]);
  const versions = [...(detail.data?.versions ?? [])].sort(
    (a, b) => b.version - a.version,
  );
  const [open, setOpen] = useState<number | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const current = detail.data?.script.current_version ?? script.current_version;
  const shown = open ?? versions[0]?.version;
  const restore = async (v: ScriptVersion) => {
    setBusy(true);
    setError(undefined);
    try {
      await scriptsApi.revise(script.id, current, {
        name: detail.data?.script.name ?? script.name,
        description: detail.data?.script.description ?? script.description,
        kind: script.kind,
        shell: v.shell,
        tier: v.tier,
        body: v.body,
        fix_body: v.fix_body ?? "",
        timeout_seconds: v.timeout_seconds,
        note: `Restored from v${v.version}`,
      });
      onRestored(`${script.name}: v${v.version} restored as v${current + 1}.`);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not restore that version",
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <Sheet open onOpenChange={(o) => (o ? null : onClose())}>
      <SheetContent className="flex w-full flex-col gap-0 overflow-y-auto p-0 sm:w-[560px] sm:max-w-[560px]">
        <SheetHeader className="border-b border-border px-5 py-4">
          <SheetTitle className="flex items-center gap-2 text-[15px]">
            <History
              aria-hidden="true"
              className="size-4 text-muted-foreground"
            />
            Version history · {script.name}
          </SheetTitle>
          <SheetDescription className="text-[13px]">
            Every saved version, newest first, with what changed from the one
            before it. Restoring an older version saves it again as a new
            version.
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-3 px-5 py-4">
          {error ? <Notice>{error}</Notice> : null}
          {detail.error ? <Notice>{detail.error}</Notice> : null}
          {detail.loading && !detail.data ? (
            <p className="m-0 text-[13px] text-muted-foreground">
              Loading versions…
            </p>
          ) : null}
          <ol
            className="m-0 flex list-none flex-col gap-2 p-0"
            aria-label="Versions"
          >
            {versions.map((v) => {
              const prev = versions.find((x) => x.version < v.version);
              const expanded = shown === v.version;
              return (
                <li
                  key={v.version}
                  className="rounded-lg border border-border bg-card"
                >
                  <button
                    type="button"
                    className="flex w-full cursor-pointer items-center gap-2 px-3 py-2 text-left"
                    aria-expanded={expanded}
                    onClick={() => setOpen(expanded ? -1 : v.version)}
                  >
                    <span className="text-sm font-semibold">v{v.version}</span>
                    {v.version === current ? (
                      <StatusChip tone="success" variant="tint">
                        Current
                      </StatusChip>
                    ) : null}
                    <span className="min-w-0 flex-1 truncate text-[12.5px] text-muted-foreground">
                      {v.created_by_email ?? "someone"} ·{" "}
                      <span title={absoluteTime(v.created_at)}>
                        {relativeTime(v.created_at)}
                      </span>
                      {v.note ? ` · ${v.note}` : ""}
                    </span>
                  </button>
                  {expanded ? (
                    <div className="border-t border-border px-3 py-2">
                      <VersionChanges version={v} previous={prev} />
                      {canWrite && v.version !== current ? (
                        <div className="mt-2">
                          <Hint text="Saves this version's body, fix, tier, shell and timeout as a new version; the history keeps every version as it was.">
                            <Button
                              size="sm"
                              intent="undo"
                              disabled={busy}
                              onClick={() => void restore(v)}
                            >
                              <RotateCcw aria-hidden="true" />
                              {busy ? "Restoring…" : `Restore v${v.version}`}
                            </Button>
                          </Hint>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ol>
        </div>
      </SheetContent>
    </Sheet>
  );
}

/** What changed in one version against the one before it. */
function VersionChanges({
  version: v,
  previous: p,
}: {
  version: ScriptVersion;
  previous?: ScriptVersion;
}) {
  if (!p)
    return (
      <>
        <p className="m-0 mb-1.5 text-[12.5px] text-foreground-secondary">
          The first version: {TIER_LABEL[v.tier]} tier, {SHELL_LABEL[v.shell]},{" "}
          {v.timeout_seconds} s timeout.
        </p>
        <Diff label="Script" before="" after={v.body} />
        {v.fix_body ? <Diff label="Fix" before="" after={v.fix_body} /> : null}
      </>
    );
  const facts: string[] = [];
  if (p.tier !== v.tier)
    facts.push(`tier ${TIER_LABEL[p.tier]} → ${TIER_LABEL[v.tier]}`);
  if (p.shell !== v.shell)
    facts.push(`shell ${SHELL_LABEL[p.shell]} → ${SHELL_LABEL[v.shell]}`);
  if (p.timeout_seconds !== v.timeout_seconds)
    facts.push(`timeout ${p.timeout_seconds} s → ${v.timeout_seconds} s`);
  const bodySame = p.body === v.body;
  const fixSame = (p.fix_body ?? "") === (v.fix_body ?? "");
  return (
    <>
      <p className="m-0 mb-1.5 text-[12.5px] text-foreground-secondary">
        Against v{p.version}:{" "}
        {facts.length ? facts.join(", ") : "same tier, shell and timeout"}
        {bodySame && fixSame ? "; the script text is the same." : "."}
      </p>
      {!bodySame ? (
        <Diff label="Script" before={p.body} after={v.body} />
      ) : null}
      {!fixSame ? (
        <Diff label="Fix" before={p.fix_body ?? ""} after={v.fix_body ?? ""} />
      ) : null}
    </>
  );
}

function Diff({
  label,
  before,
  after,
}: {
  label: string;
  before: string;
  after: string;
}) {
  const lines = lineDiff(before, after);
  return (
    <figure className="m-0 mb-2">
      <figcaption className="mb-1 text-xs font-medium text-muted-foreground">
        {label}
      </figcaption>
      <pre
        className="m-0 max-h-64 overflow-auto rounded-md border border-border bg-muted/40 p-2 font-mono text-[12px] leading-[18px]"
        aria-label={`${label} changes`}
      >
        {lines.map((l, i) => (
          <div
            key={i}
            className={cn(
              "whitespace-pre-wrap",
              l.op === "+" && "bg-tone-success-bg text-tone-success-fg",
              l.op === "-" && "bg-tone-danger-bg text-tone-danger-fg",
            )}
          >
            <span aria-hidden="true">{l.op === " " ? "  " : `${l.op} `}</span>
            <span className="sr-only">
              {l.op === "+" ? "added: " : l.op === "-" ? "removed: " : ""}
            </span>
            {l.text}
          </div>
        ))}
      </pre>
    </figure>
  );
}

/**
 * The archived scripts, with Restore: an archive is not a deletion, and this
 * is where it is undone later.
 */
export function ArchivedScripts({
  canWrite,
  reloadKey,
  onRestore,
}: {
  canWrite: boolean;
  reloadKey: number;
  onRestore: (s: Script) => void;
}) {
  const lib = useAsync(() => scriptsApi.library(true), [reloadKey]);
  const archived = (lib.data?.scripts ?? []).filter((s) => s.archived_at);
  return (
    <section
      aria-label="Archived scripts"
      className="mt-3 rounded-lg border border-border bg-card p-3 shadow-sm"
    >
      <h4 className="m-0 mb-2 text-[13.5px] font-semibold">Archived scripts</h4>
      {lib.error ? <Notice>{lib.error}</Notice> : null}
      {lib.loading && !lib.data ? (
        <p className="m-0 text-[13px] text-muted-foreground">Loading…</p>
      ) : archived.length === 0 ? (
        <p className="m-0 text-[13px] text-muted-foreground">
          No script is archived.
        </p>
      ) : (
        <ul className="m-0 flex list-none flex-col p-0">
          {archived.map((s) => (
            <li
              key={s.id}
              className="flex items-center gap-2 border-t border-border py-1.5 text-[13px] first:border-t-0"
            >
              <span className="min-w-0 flex-1 truncate">
                <span className="font-medium">{s.name}</span>{" "}
                <span className="text-muted-foreground">
                  · v{s.current_version} · {TIER_LABEL[s.current.tier]} ·
                  archived{" "}
                  <span title={absoluteTime(s.archived_at ?? null)}>
                    {relativeTime(s.archived_at ?? null)}
                  </span>
                </span>
              </span>
              {canWrite ? (
                <Hint text="Brings the script back into the library at the version it had; it can run again.">
                  <Button size="sm" intent="undo" onClick={() => onRestore(s)}>
                    <RotateCcw aria-hidden="true" />
                    Restore
                  </Button>
                </Hint>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
