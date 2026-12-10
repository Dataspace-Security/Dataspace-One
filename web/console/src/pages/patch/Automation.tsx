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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { TimeField } from "../../components/date-time";
import { Button, buttonVariants } from "@/components/ui/button";
import { CARD, CardHead, NUM, PanelHead } from "./shared";
import { WindowsChannelsCard } from "./WindowsChannels";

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
      <ApprovalRulesCard onChanged={onChanged} />
      <AutoDownloadPolicyCard />
      <RebootCard />
      <WindowsChannelsCard />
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

function splitList(v: string): string[] {
  return v
    .split(",")
    .map((s) => s.trim())
    .filter((s, i, all) => s !== "" || i === all.length - 1);
}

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
            className={buttonVariants({
              variant: "outline",
              size: "sm",
              intent: "danger",
            })}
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
          <fieldset className="m-0 flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
            <legend className="mb-1 w-full text-xs font-semibold">
              Classifications. None selected means any.
            </legend>
            {CLASSIFICATIONS.map((c) => (
              <label key={c} className="checkbox !mb-0">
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
          <fieldset className="m-0 flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
            <legend className="mb-1 w-full text-xs font-semibold">
              Severities. None selected means any.
            </legend>
            {SEVERITIES.map((s) => (
              <label key={s} className="checkbox !mb-0">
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
            <label htmlFor="rule-vendors">
              Vendors (comma separated, empty for any)
            </label>
            <Input
              id="rule-vendors"
              value={(draft.vendors ?? []).join(", ")}
              onChange={(e) =>
                setDraft({ ...draft, vendors: splitList(e.target.value) })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="rule-products">
              Products, as in the patch title (comma separated)
            </label>
            <Input
              id="rule-products"
              value={(draft.products ?? []).join(", ")}
              onChange={(e) =>
                setDraft({ ...draft, products: splitList(e.target.value) })
              }
            />
          </div>
          <div className="flex flex-wrap gap-3">
            <div className="field">
              <label htmlFor="rule-vmin">Lowest version</label>
              <Input
                id="rule-vmin"
                value={draft.version_min ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, version_min: e.target.value })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="rule-vmax">Highest version</label>
              <Input
                id="rule-vmax"
                value={draft.version_max ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, version_max: e.target.value })
                }
              />
            </div>
          </div>
          <div className="field">
            <label htmlFor="rule-trigger">When</label>
            <Select
              value={draft.trigger ?? "arrival"}
              onValueChange={(v) =>
                setDraft({
                  ...draft,
                  trigger: v as "arrival" | "patch_tuesday",
                })
              }
            >
              <SelectTrigger id="rule-trigger">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="arrival">
                  A set time after the patch arrives
                </SelectItem>
                <SelectItem value="patch_tuesday">
                  On Patch Tuesday (the second Tuesday), plus days
                </SelectItem>
              </SelectContent>
            </Select>
          </div>
          {draft.trigger === "patch_tuesday" ? (
            <div className="field">
              <label htmlFor="rule-pt-offset">Days after Patch Tuesday</label>
              <Input
                id="rule-pt-offset"
                type="number"
                className={NUM}
                min={0}
                max={27}
                value={draft.patch_tuesday_offset_days ?? 0}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    patch_tuesday_offset_days: Number(e.target.value),
                  })
                }
              />
            </div>
          ) : null}
          <label className="checkbox">
            <input
              type="checkbox"
              checked={draft.kev_fast_track ?? false}
              onChange={(e) =>
                setDraft({ ...draft, kev_fast_track: e.target.checked })
              }
            />
            Fast-track known-exploited fixes: no wait, emergency speed
          </label>
          <div className="field">
            <label htmlFor="rule-delay">
              Wait after the patch arrives (hours)
            </label>
            <Input
              id="rule-delay"
              type="number"
              className={NUM}
              min={0}
              max={8760}
              value={draft.delay_hours}
              onChange={(e) =>
                setDraft({ ...draft, delay_hours: Number(e.target.value) })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="rule-ring">Stop automatic rollout at</label>
            <Select
              value={String(draft.max_ring)}
              onValueChange={(v) => setDraft({ ...draft, max_ring: Number(v) })}
            >
              <SelectTrigger id="rule-ring" className="w-full max-w-md">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {FLEET_RINGS.map((name, i) => (
                  <SelectItem key={name} value={String(i)}>
                    The {name} ring. It does not widen past this.
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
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
        <Select value={r.mode} onValueChange={(v) => set({ mode: v })}>
          <SelectTrigger id="rb-mode" className="w-full max-w-md">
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
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 [&_.field]:mb-0">
          <div className="field">
            <label htmlFor="rb-n">Times they may wait (0 = no cap)</label>
            <Input
              id="rb-n"
              type="number"
              className={NUM}
              min={0}
              max={20}
              value={r.max_deferrals}
              onChange={(e) => set({ max_deferrals: Number(e.target.value) })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-h">For at most (hours, 0 = no cap)</label>
            <Input
              id="rb-h"
              type="number"
              className={NUM}
              min={0}
              max={720}
              value={r.max_defer_hours}
              onChange={(e) => set({ max_defer_hours: Number(e.target.value) })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-step">Each wait lasts (minutes)</label>
            <Input
              id="rb-step"
              type="number"
              className={NUM}
              min={5}
              max={1440}
              value={r.defer_step_minutes}
              onChange={(e) =>
                set({ defer_step_minutes: Number(e.target.value) })
              }
            />
          </div>
        </div>
      ) : null}
      {r.mode !== "never" ? (
        <>
          <div className="grid items-start gap-3 sm:grid-cols-2">
            <TimeField
              id="rb-ws"
              label={`Window start, UTC${r.mode === "deferrable" ? " (optional)" : ""}`}
              value={r.window_start}
              onChange={(v) => set({ window_start: v })}
            />
            <TimeField
              id="rb-we"
              label="Window end, UTC"
              value={r.window_end}
              onChange={(v) => set({ window_end: v })}
            />
          </div>
          <div className="field">
            <label htmlFor="rb-cd">
              Countdown before a forced restart (minutes)
            </label>
            <Input
              id="rb-cd"
              type="number"
              className={NUM}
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
          ? `${imp.entries} CVEs from catalogue ${imp.catalog_version || "unversioned"}, ${imp.source === "cisa" ? "fetched from cisa.gov" : "uploaded"} by ${imp.imported_by} `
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
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          title="The server downloads the catalogue from cisa.gov over verified TLS. Not for air-gapped deployments."
          onClick={() => {
            setBusy(true);
            setError(undefined);
            setNotice(undefined);
            patchLiveApi
              .fetchKEV()
              .then((res) => {
                setNotice(
                  `Fetched ${res.entries} known-exploited CVEs from CISA (catalogue ${res.catalog_version || "unversioned"}).`,
                );
                kev.reload();
                onChanged();
              })
              .catch((err) =>
                setError(err instanceof Error ? err.message : "Fetch failed"),
              )
              .finally(() => setBusy(false));
          }}
        >
          Fetch from CISA
        </Button>
      </div>
    </form>
  );
}

function ApprovalRulesCard({ onChanged }: { onChanged: () => void }) {
  const loaded = useAsync(() => patchLiveApi.approvalSettings(), []);
  const general = useAsync(() => patchLiveApi.patchSettings(), []);
  const [minApprovers, setMinApprovers] = useState(1);
  const [sod, setSod] = useState(false);
  const [critDays, setCritDays] = useState(7);
  const [highDays, setHighDays] = useState(30);
  const [medDays, setMedDays] = useState(60);
  const [lowDays, setLowDays] = useState(90);
  const [unverifiedHrs, setUnverifiedHrs] = useState(6);
  const [autoRepair, setAutoRepair] = useState(false);
  const [preDownload, setPreDownload] = useState(true);
  const [seeded, setSeeded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  if (!seeded && loaded.data && general.data) {
    const a = loaded.data;
    setMinApprovers(a.min_approvers || 1);
    setSod(Boolean(a.separation_of_duties));
    setCritDays(
      a.deadline_critical_hours
        ? Math.round(a.deadline_critical_hours / 24)
        : 7,
    );
    setHighDays(
      a.deadline_high_hours ? Math.round(a.deadline_high_hours / 24) : 30,
    );
    setMedDays(
      a.deadline_medium_hours ? Math.round(a.deadline_medium_hours / 24) : 60,
    );
    setLowDays(
      a.deadline_low_hours ? Math.round(a.deadline_low_hours / 24) : 90,
    );
    setUnverifiedHrs(general.data.unverified_after_hours || 6);
    setAutoRepair(Boolean(general.data.auto_repair));
    setPreDownload(general.data.pre_download !== false);
    setSeeded(true);
  }

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      await patchLiveApi.setApprovalSettings({
        min_approvers: minApprovers,
        separation_of_duties: sod,
        deadline_critical_hours: Math.max(1, critDays) * 24,
        deadline_high_hours: Math.max(1, highDays) * 24,
        deadline_medium_hours: Math.max(1, medDays) * 24,
        deadline_low_hours: Math.max(1, lowDays) * 24,
      });
      await patchLiveApi.setPatchSettings({
        unverified_after_hours: Math.max(1, unverifiedHrs),
        auto_repair: autoRepair,
        pre_download: preDownload,
      });
      setNotice(
        "Approval rules, severity deadlines, and verification timeout saved.",
      );
      loaded.reload();
      general.reload();
      onChanged();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not save approval rules",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className={CARD}
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <CardHead
        title="Approval rules and deadlines"
        description="How many people must approve, how long each severity may wait, and when a missing install is repaired."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6 [&_.field]:mb-0">
        <div className="field">
          <label
            htmlFor="pol-min-approvers"
            title="Distinct people required before a package or deployment proceeds."
          >
            Approvers
          </label>
          <Input
            id="pol-min-approvers"
            type="number"
            className={NUM}
            min={1}
            max={10}
            value={minApprovers}
            onChange={(e) => setMinApprovers(Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label
            htmlFor="pol-unverified-hrs"
            title="Hours an install may wait for inventory before it counts as failed."
          >
            Confirm within (h)
          </label>
          <Input
            id="pol-unverified-hrs"
            type="number"
            className={NUM}
            min={1}
            max={720}
            value={unverifiedHrs}
            onChange={(e) => setUnverifiedHrs(Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label
            htmlFor="pol-dl-crit"
            title="Days until a critical update is non-compliant."
          >
            Critical (days)
          </label>
          <Input
            id="pol-dl-crit"
            type="number"
            className={NUM}
            min={1}
            value={critDays}
            onChange={(e) => setCritDays(Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label
            htmlFor="pol-dl-high"
            title="Days until a high update is non-compliant."
          >
            High (days)
          </label>
          <Input
            id="pol-dl-high"
            type="number"
            className={NUM}
            min={1}
            value={highDays}
            onChange={(e) => setHighDays(Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label
            htmlFor="pol-dl-med"
            title="Days until a medium update is non-compliant."
          >
            Medium (days)
          </label>
          <Input
            id="pol-dl-med"
            type="number"
            className={NUM}
            min={1}
            value={medDays}
            onChange={(e) => setMedDays(Number(e.target.value))}
          />
        </div>
        <div className="field">
          <label
            htmlFor="pol-dl-low"
            title="Days until a low update is non-compliant."
          >
            Low (days)
          </label>
          <Input
            id="pol-dl-low"
            type="number"
            className={NUM}
            min={1}
            value={lowDays}
            onChange={(e) => setLowDays(Number(e.target.value))}
          />
        </div>
      </div>
      <div className="flex flex-wrap gap-x-6 gap-y-2">
        <label
          className="checkbox !mb-0"
          title="The person who approved a package cannot deploy it."
        >
          <input
            type="checkbox"
            checked={sod}
            onChange={(e) => setSod(e.target.checked)}
          />
          Approver cannot deploy the same package
        </label>
        <label
          className="checkbox !mb-0"
          title="Opens a repair deployment for approval. A rollback or a block is left alone."
        >
          <input
            type="checkbox"
            checked={autoRepair}
            onChange={(e) => setAutoRepair(e.target.checked)}
          />
          Repair a device when a verified install disappears
        </label>
        <label
          className="checkbox !mb-0"
          title="Devices download the package while a deployment waits for approval, so it installs as soon as it is approved. Nothing installs before approval. Each deployment can turn this off."
        >
          <input
            type="checkbox"
            checked={preDownload}
            onChange={(e) => setPreDownload(e.target.checked)}
          />
          Download on devices before approval
        </label>
      </div>
      <Button
        type="submit"
        intent="approve"
        disabled={busy}
        title="Save approval rules, SLA deadlines, and verification timeout for this workspace."
      >
        {busy ? "Saving…" : "Save approval rules"}
      </Button>
    </form>
  );
}

function AutoDownloadPolicyCard() {
  const st = useAsync(() => patchLiveApi.acqPolicy(), []);
  const [appId, setAppId] = useState("");
  const [product, setProduct] = useState("Windows 11 Version 24H2");
  const [maxGB, setMaxGB] = useState<number | undefined>();
  const [keepN, setKeepN] = useState<number | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const cur = st.data?.file?.policy;
  const maxDown = maxGB ?? cur?.limits?.max_download_gb_per_run ?? 0;
  const keepLast = keepN ?? cur?.limits?.keep_last_n_versions ?? 0;

  const save = async (next: NonNullable<typeof cur>, reason: string) => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const res = await patchLiveApi.setAcqPolicy({ policy: next, reason });
      setNotice(
        res.requires_approval
          ? "Submitted source change for second administrator approval."
          : `Saved auto-download policy v${res.file.policy_version}.`,
      );
      st.reload();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not save auto-download policy",
      );
    } finally {
      setBusy(false);
    }
  };

  const addApp = () => {
    if (!appId.trim() || !cur) return;
    const next = {
      ...cur,
      apps: [
        ...(cur.apps ?? []),
        {
          source: "winget",
          id: appId.trim(),
          arch: ["x64"],
          channel: "latest",
          enabled: true,
          note: "",
        },
      ],
    };
    setAppId("");
    void save(next, `Add ${appId.trim()}`);
  };

  const addWin = () => {
    if (!product.trim() || !cur) return;
    const next = {
      ...cur,
      windows: [
        ...(cur.windows ?? []),
        {
          product: product.trim(),
          build: 26100,
          arch: "x64",
          classification: "security",
          enabled: true,
        },
      ],
    };
    void save(next, `Track ${product.trim()}`);
  };

  return (
    <div className={CARD}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <CardHead
          title="Auto-download policy"
          description="A new source waits for a second administrator. Nothing is downloaded unless this server may reach the internet."
        />
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy || st.data?.outbound_enabled === false}
          title={
            st.data?.outbound_enabled === false
              ? "This server is not allowed to download. Set DLP_PATCH_ACQUIRE=1 on a host that may reach the internet."
              : "Ask this server to fetch approved requests now."
          }
          onClick={() => {
            setBusy(true);
            setError(undefined);
            patchLiveApi
              .runNowAcqPolicy()
              .then(() => {
                setNotice("Acquisition Run now requested.");
                st.reload();
              })
              .catch((err) =>
                setError(err instanceof Error ? err.message : "Run now failed"),
              )
              .finally(() => setBusy(false));
          }}
        >
          Run now
        </Button>
      </div>
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {st.data?.pending ? (
        <div className="mb-3 rounded-[8px] border border-border bg-muted/40 p-3 text-xs">
          <p className="m-0 font-medium">
            Pending source change proposed by {st.data.pending.proposed_by} (
            {relativeTime(st.data.pending.proposed_at)})
          </p>
          <div className="mt-2 flex gap-2">
            <Button
              type="button"
              size="sm"
              intent="approve"
              disabled={busy}
              onClick={() => {
                if (!st.data?.pending) return;
                setBusy(true);
                patchLiveApi
                  .approveAcqPolicy(st.data.pending.id)
                  .then(() => {
                    setNotice("Pending auto-download policy approved.");
                    st.reload();
                  })
                  .catch((err) =>
                    setError(
                      err instanceof Error ? err.message : "Approve failed",
                    ),
                  )
                  .finally(() => setBusy(false));
              }}
            >
              Approve change
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => {
                if (!st.data?.pending) return;
                setBusy(true);
                patchLiveApi
                  .rejectAcqPolicy(st.data.pending.id, "Rejected in console")
                  .then(() => {
                    setNotice("Pending change rejected.");
                    st.reload();
                  })
                  .catch((err) =>
                    setError(
                      err instanceof Error ? err.message : "Reject failed",
                    ),
                  )
                  .finally(() => setBusy(false));
              }}
            >
              Reject
            </Button>
          </div>
        </div>
      ) : null}
      {cur ? (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-end gap-3 [&_.field]:mb-0">
            <div className="field">
              <label htmlFor="acq-max-gb">Max GB per run (0 = no cap)</label>
              <Input
                id="acq-max-gb"
                type="number"
                className={NUM}
                min={0}
                max={10000}
                value={maxDown}
                onChange={(e) => setMaxGB(Number(e.target.value))}
              />
            </div>
            <div className="field">
              <label htmlFor="acq-keep-n">Versions to keep (0 = by age)</label>
              <Input
                id="acq-keep-n"
                type="number"
                className={NUM}
                min={0}
                max={100}
                value={keepLast}
                onChange={(e) => setKeepN(Number(e.target.value))}
              />
            </div>
            <div className="field min-w-[220px] flex-1">
              <label htmlFor="acq-win">Windows release</label>
              <Input
                id="acq-win"
                className="h-9"
                value={product}
                onChange={(e) => setProduct(e.target.value)}
              />
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy || !product.trim()}
              onClick={addWin}
            >
              Add
            </Button>
            <div className="field min-w-[180px] flex-1">
              <label htmlFor="acq-app">Winget id</label>
              <Input
                id="acq-app"
                className="h-9"
                placeholder="Mozilla.Firefox"
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
              />
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy || !appId.trim()}
              onClick={addApp}
            >
              Add
            </Button>
          </div>
          {st.data?.outbound_enabled === false ? (
            <p className="m-0 text-xs text-muted-foreground">
              This server will not download until DLP_PATCH_ACQUIRE=1 is set.
            </p>
          ) : null}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>
              Version v{st.data?.file.policy_version ?? 0} ·{" "}
              {(cur.windows ?? []).length} Windows · {(cur.apps ?? []).length}{" "}
              apps · {(cur.sources ?? []).length} custom sources
              {st.data?.run_now_requested_at
                ? ` · Last run-now: ${relativeTime(st.data.run_now_requested_at)}`
                : ""}
            </span>
            <Button
              type="button"
              size="sm"
              intent="approve"
              disabled={busy}
              onClick={() =>
                void save(
                  {
                    ...cur,
                    limits: {
                      max_download_gb_per_run: maxDown,
                      keep_last_n_versions: keepLast,
                    },
                  },
                  "Update limits",
                )
              }
            >
              Save auto-download policy
            </Button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
