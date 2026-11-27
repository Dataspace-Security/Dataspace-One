import { useState } from "react";
import { absoluteTime, relativeTime } from "../../lib/format";
import { SEVERITIES, severityLabel } from "../../lib/patchNeeded";
import {
  CLASSIFICATIONS,
  FLEET_RINGS,
  classificationLabel,
  patchLiveApi,
  ruleSummary,
  type RebootSettings,
  type RuleInput,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { ConfirmButton, EmptyState, Notice } from "../../components/ui";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { CARD, CardHead, PanelHead } from "./shared";

/**
 * Automation, on the Patches page (owners and admins): auto-approve rules,
 * the reboot policy every device follows, and the CISA KEV list.
 */
export function AutomationPanel({ onChanged }: { onChanged: () => void }) {
  return (
    <section
      aria-label="Automation"
      id="automation"
      className="flex min-w-0 flex-col gap-4"
    >
      <PanelHead
        className="mb-0"
        title="Automation"
        description="Standing approvals, how machines restart after an update, and the known-exploited list that ranks patches first."
      />
      <RulesCard onChanged={onChanged} />
      <RebootCard />
      <KEVCard onChanged={onChanged} />
    </section>
  );
}

const EMPTY_RULE: RuleInput = {
  name: "",
  enabled: true,
  classifications: ["security"],
  severities: ["critical"],
  kev_only: false,
  delay_hours: 24,
  max_ring: 0,
  speed: "standard",
};

function toggle(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v];
}

function RulesCard({ onChanged }: { onChanged: () => void }) {
  const rules = useAsync(() => patchLiveApi.rules(), []);
  const [draft, setDraft] = useState<RuleInput | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
      rules.reload();
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={CARD}>
      <CardHead
        title="Auto-approve rules"
        description="A rule approves a matching patch as one approver once it has waited the delay, and deploys it through the fleet rings up to the ring you choose; beyond it a person widens the deployment. A severity that needs two approvers still needs a person for the second."
      />
      {error ? <Notice>{error}</Notice> : null}
      {rules.data && rules.data.length === 0 && !draft ? (
        <EmptyState>No rules: every patch waits for a person.</EmptyState>
      ) : null}
      {(rules.data ?? []).map((r) => (
        <div
          key={r.id}
          className="flex items-center gap-3 border-t border-border py-2.5 first:border-t-0"
        >
          <label className="checkbox !mb-0" style={{ flex: 1 }}>
            <input
              type="checkbox"
              checked={r.enabled}
              disabled={busy}
              onChange={(e) =>
                void run(() =>
                  patchLiveApi.updateRule(r.id, {
                    ...r,
                    enabled: e.target.checked,
                  }),
                )
              }
            />
            <span>
              <strong>{r.name}</strong>: {ruleSummary(r)}
              <span className="text-muted-foreground">
                {" "}
                · {r.speed}
                {r.last_run_at
                  ? ` · last acted ${relativeTime(r.last_run_at)}: ${r.last_result}`
                  : ""}
              </span>
            </span>
          </label>
          {/* Deleting a rule can't be undone: the first click arms the
              button and names the rule, the second deletes it. */}
          <ConfirmButton
            className={buttonVariants({ variant: "outline", size: "sm", intent: "danger" })}
            disabled={busy}
            label="Delete"
            armedLabel={`Confirm delete “${r.name}”`}
            onConfirm={() => void run(() => patchLiveApi.deleteRule(r.id))}
          />
        </div>
      ))}
      {draft ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void run(() => patchLiveApi.createRule(draft)).then(() =>
              setDraft(undefined),
            );
          }}
        >
          <div className="field">
            <label htmlFor="rule-name">Name</label>
            <Input
              id="rule-name"
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </div>
          <fieldset className="field">
            <legend>Classifications (none: any)</legend>
            {CLASSIFICATIONS.map((c) => (
              <label key={c} className="checkbox">
                <input
                  type="checkbox"
                  checked={draft.classifications.includes(c)}
                  onChange={() =>
                    setDraft({
                      ...draft,
                      classifications: toggle(draft.classifications, c),
                    })
                  }
                />
                {classificationLabel(c)}
              </label>
            ))}
          </fieldset>
          <fieldset className="field">
            <legend>Severities (none: any)</legend>
            {SEVERITIES.map((s) => (
              <label key={s} className="checkbox">
                <input
                  type="checkbox"
                  checked={draft.severities.includes(s)}
                  onChange={() =>
                    setDraft({
                      ...draft,
                      severities: toggle(draft.severities, s),
                    })
                  }
                />
                {severityLabel(s)}
              </label>
            ))}
          </fieldset>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={draft.kev_only}
              onChange={(e) =>
                setDraft({ ...draft, kev_only: e.target.checked })
              }
            />
            Only patches that fix a known-exploited (KEV) CVE
          </label>
          <div className="field">
            <label htmlFor="rule-delay">
              Wait after the patch arrives (hours)
            </label>
            <Input
              id="rule-delay"
              type="number"
              className="max-w-[120px]"
              min={0}
              max={8760}
              value={draft.delay_hours}
              onChange={(e) =>
                setDraft({ ...draft, delay_hours: Number(e.target.value) })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="rule-ring">Deploy on its own up to</label>
            <select
              id="rule-ring"
              className="select"
              value={draft.max_ring}
              onChange={(e) =>
                setDraft({ ...draft, max_ring: Number(e.target.value) })
              }
            >
              {FLEET_RINGS.map((name, i) => (
                <option key={name} value={i}>
                  the {name} ring
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="rule-speed">Speed</label>
            <Select
              value={draft.speed}
              onValueChange={(v) => setDraft({ ...draft, speed: v })}
            >
              <SelectTrigger id="rule-speed">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="standard">
                  Standard: a day per ring, 90% installed to widen
                </SelectItem>
                <SelectItem value="cautious">
                  Cautious: a person widens every ring
                </SelectItem>
                <SelectItem value="emergency">
                  Emergency: no ring waits
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
          <p className="mt-0 mb-3 text-[13px] text-foreground-secondary">
            Reads: {ruleSummary(draft)}.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy || !draft.name.trim()}>
              Save rule
            </Button>
            <Button
              type="button"
              intent="neutral"
              onClick={() => setDraft(undefined)}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <Button
          type="button"
          intent="approve"
          className="mt-2"
          onClick={() => setDraft({ ...EMPTY_RULE })}
        >
          Add a rule
        </Button>
      )}
    </div>
  );
}

function RebootCard() {
  const settings = useAsync(() => patchLiveApi.reboot(), []);
  const [draft, setDraft] = useState<RebootSettings | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const r = draft ?? settings.data;
  if (!r) return null;
  const set = (p: Partial<RebootSettings>) => {
    setSaved(false);
    setDraft({ ...r, ...p });
  };

  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        setBusy(true);
        setError(undefined);
        patchLiveApi
          .setReboot(r)
          .then((next) => {
            setDraft(next);
            setSaved(true);
            settings.reload();
          })
          .catch((err) =>
            setError(err instanceof Error ? err.message : "Could not save"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h3 className="m-0 text-[15px] font-semibold tracking-tight">
        Restarts after an update
      </h3>
      <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
        {r.configured
          ? `Every device follows this${r.updated_by ? `, set by ${r.updated_by}` : ""}${r.updated_at ? ` ${relativeTime(r.updated_at)}` : ""}.`
          : "Not set: each deployment's own reboot rule applies. Save to make devices follow this policy."}{" "}
        On Windows the user is asked in a message box; macOS and Linux have no
        prompt yet, so there a deferrable restart happens at the limit.
      </p>
      {error ? <Notice>{error}</Notice> : null}
      {saved ? (
        <Notice tone="success">
          Saved. Devices pick it up at their next check-in.
        </Notice>
      ) : null}
      <div className="field">
        <label htmlFor="rb-mode">When a restart is needed</label>
        <Select
          value={r.mode}
          onValueChange={(v) => set({ mode: v })}
        >
          <SelectTrigger id="rb-mode">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="deferrable">
              Ask the user; they may put it off, then it is forced
            </SelectItem>
            <SelectItem value="window">
              Restart in the maintenance window, without asking
            </SelectItem>
            <SelectItem value="never">
              Never restart on its own (show it as pending)
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      {r.mode === "deferrable" ? (
        <>
          <div className="field">
            <label htmlFor="rb-n">
              The user may put it off (times, 0 = no limit by count)
            </label>
            <Input
              id="rb-n"
              type="number"
              className="max-w-[120px]"
              min={0}
              max={20}
              value={r.max_deferrals}
              onChange={(e) => set({ max_deferrals: Number(e.target.value) })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-h">
              for at most (hours, 0 = no limit by time)
            </label>
            <Input
              id="rb-h"
              type="number"
              className="max-w-[120px]"
              min={0}
              max={720}
              value={r.max_defer_hours}
              onChange={(e) => set({ max_defer_hours: Number(e.target.value) })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-step">One deferral lasts (minutes)</label>
            <Input
              id="rb-step"
              type="number"
              className="max-w-[120px]"
              min={5}
              max={1440}
              value={r.defer_step_minutes}
              onChange={(e) =>
                set({ defer_step_minutes: Number(e.target.value) })
              }
            />
          </div>
        </>
      ) : null}
      {r.mode !== "never" ? (
        <>
          <div className="field">
            <label htmlFor="rb-ws">
              Maintenance window start (UTC
              {r.mode === "deferrable" ? ", optional" : ""})
            </label>
            <Input
              id="rb-ws"
              type="time"
              value={r.window_start}
              onChange={(e) => set({ window_start: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-we">Maintenance window end (UTC)</label>
            <Input
              id="rb-we"
              type="time"
              value={r.window_end}
              onChange={(e) => set({ window_end: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-cd">
              Countdown before a forced restart (minutes)
            </label>
            <Input
              id="rb-cd"
              type="number"
              className="max-w-[120px]"
              min={1}
              max={120}
              value={r.countdown_minutes}
              onChange={(e) =>
                set({ countdown_minutes: Number(e.target.value) })
              }
            />
          </div>
        </>
      ) : null}
      <Button type="submit" disabled={busy}>
        {busy ? "Saving…" : "Save restart policy"}
      </Button>
    </form>
  );
}

function KEVCard({ onChanged }: { onChanged: () => void }) {
  const kev = useAsync(
    () => patchLiveApi.updates().then((u) => u.kev_import),
    [],
  );
  const [file, setFile] = useState<File | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const imp = kev.data;

  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        if (!file) return;
        setBusy(true);
        setError(undefined);
        setNotice(undefined);
        patchLiveApi
          .importKEV(file)
          .then((res) => {
            setNotice(
              `Imported ${res.entries} known-exploited CVEs (catalogue ${res.catalog_version || "unversioned"}).`,
            );
            kev.reload();
            onChanged();
          })
          .catch((err) =>
            setError(err instanceof Error ? err.message : "Import failed"),
          )
          .finally(() => setBusy(false));
      }}
    >
      <h3 className="m-0 text-[15px] font-semibold tracking-tight">
        Known exploited vulnerabilities (CISA KEV)
      </h3>
      <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
        {imp
          ? `${imp.entries} CVEs from catalogue ${imp.catalog_version || "unversioned"}, imported by ${imp.imported_by} `
          : "No list imported yet. "}
        {imp ? (
          <span title={absoluteTime(imp.imported_at)}>
            {relativeTime(imp.imported_at)}.{" "}
          </span>
        ) : null}
        Upload known_exploited_vulnerabilities.json from CISA; an import
        replaces the list. A patch that fixes a listed CVE goes to the top and
        can be expedited. Record which CVEs a patch fixes from its row's package
        (the CVE list), or name them in the title.
      </p>
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Input
          type="file"
          className="max-w-sm"
          accept="application/json,.json"
          aria-label="KEV JSON file"
          onChange={(e) => setFile(e.target.files?.[0])}
        />
        <Button type="submit" intent="approve" disabled={busy || !file}>
          {busy ? "Importing…" : "Import"}
        </Button>
      </div>
    </form>
  );
}
