import { Fragment, useEffect, useState } from "react";
import {
  Link,
  useLocation,
  useNavigate,
  useSearchParams,
} from "react-router-dom";
import {
  api,
  policyApi,
  isPendingPublish,
  type Policy,
  type PolicyEvidence,
  type PolicyStage,
  type PublishOutcome,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime } from "../lib/format";
import { policyStatus } from "../lib/protection";
import { rolloutSummary, type RolloutLine } from "../lib/rolloutSummary";
import { evidenceLine, STAGE_INFO, STAGES, stageBadge } from "../lib/stages";
import { useAsync } from "../lib/useAsync";
import { useMediaQuery } from "../lib/useMediaQuery";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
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
import { MoreHorizontal } from "lucide-react";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
  SeverityBadge,
} from "../components/ui";
import { PolicyChannels } from "./PolicyChannels";
import { downloadPolicies, ImportPoliciesSheet } from "./PolicyCode";
import {
  PolicyEditor,
  emptyEditorState,
  stateFromDetail,
  type EditorState,
} from "./PolicyEditor";
import {
  ImpactPreview,
  PendingBar,
  PublishedVersions,
  ReviewPublishSheet,
  useImpactPreview,
} from "./PolicyPublish";

/**
 * Every version a policy has ever published, newest first.
 *
 * GET /api/v1/policies/{id}/versions has returned this since PublishVersion
 * itself shipped -- every create and every update writes an immutable
 * version -- but nothing in the console read it back: the table showed only
 * the current version number, with no way to see what an earlier one said.
 * That is the fact an incident's own record cites ("this fired under policy
 * version 4") and the one worth checking before assuming a past incident
 * matches the rule in force today.
 *
 * A sub-component, not inline state on Policies itself, the same reason
 * Incidents.tsx's IncidentRow owns its own ticket-filing state: the fetch
 * belongs to whichever row is expanded, not to the page.
 */
function PolicyVersionHistory({
  policyId,
  onUnauthenticated,
}: {
  policyId: string;
  onUnauthenticated: () => void;
}) {
  const versions = useAsync(() => policyApi.versions(policyId), [policyId], {
    onUnauthenticated,
  });

  if (versions.loading && !versions.data) return <Loading />;
  if (versions.error) return <Notice>{versions.error}</Notice>;

  const rows = versions.data ?? [];
  if (rows.length === 0) {
    return (
      <p className="tile-note">
        No versions published yet -- this policy was created but never saved
        with a rule.
      </p>
    );
  }

  return (
    <div>
      {rows.map((v) => (
        <details key={v.version} className="rule-json">
          <summary>
            v{v.version} — published {absoluteTime(v.created_at)}
          </summary>
          <pre>{JSON.stringify(v.document, null, 2)}</pre>
        </details>
      ))}
    </div>
  );
}

type Editing =
  | { mode: "closed" }
  | { mode: "new" }
  | { mode: "edit"; id: string; state: EditorState; stage: PolicyStage };

export function Policies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  // What is live and what is not yet. Refreshed with every change made here,
  // and on a timer for changes made elsewhere (a colleague's publish, a
  // detector saved on its own page).
  const pending = useAsync(() => api.bundlePending(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const bundles = useAsync(() => api.bundles(), [], { onUnauthenticated });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // Each policy's stage and what it has done since it got there.
  // Where the last publish has got to, for the status line under the header.
  const rollout = useAsync(() => api.rolloutStatus(), [], {
    onUnauthenticated,
    refreshMs: 30_000,
  });
  const evidence = useAsync(() => api.policyEvidence(), [], {
    refreshMs: 120_000,
    onUnauthenticated,
  });
  const evidenceFor = new Map<string, PolicyEvidence>(
    (evidence.data ?? []).map((e) => [e.policy_id, e]),
  );
  const impact = useImpactPreview();
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [error, setError] = useState<string | undefined>();
  const [historyFor, setHistoryFor] = useState<string | undefined>();
  const toggleHistory = (id: string) =>
    setHistoryFor((cur) => (cur === id ? undefined : id));
  // Below 640 px the list is a stack of cards: seven columns, a stage select
  // and three row buttons do not fit a phone, and the page must not scroll
  // sideways.
  const narrow = useMediaQuery(POLICY_CARDS_QUERY);
  // The list, or the channel x setting matrix derived from it.
  const [view, setView] = useState<"list" | "channels">("list");
  const [reviewing, setReviewing] = useState(false);
  const [importing, setImporting] = useState(false);
  const [published, setPublished] = useState<
    { result: PublishOutcome; scope: string } | undefined
  >();
  const location = useLocation();
  const navigate = useNavigate();

  const isAdmin = session.role === "owner" || session.role === "admin";
  const canPublish = pending.data?.can_publish ?? false;

  // Every edit here changes what is pending.
  const changed = () => {
    policies.reload();
    pending.reload();
    evidence.reload();
  };

  const onPublished = (result: PublishOutcome, scope: string) => {
    setReviewing(false);
    setPublished({ result, scope });
    impact.clear();
    pending.reload();
    bundles.reload();
    evidence.reload();
  };

  const setStage = async (policy: Policy, stage: PolicyStage) => {
    setError(undefined);
    try {
      await api.setPolicyStage(policy.ID, stage);
      changed();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the stage",
      );
    }
  };

  // /bundles now lands on this page's history (App.tsx); scroll there once
  // it has rendered.
  const versionsReady = bundles.data !== undefined;
  useEffect(() => {
    if (location.hash === "#versions" && versionsReady) {
      document.getElementById("versions")?.scrollIntoView({ block: "start" });
    }
  }, [location.hash, versionsReady]);

  const openEdit = async (policy: Policy) => {
    setError(undefined);
    try {
      // The stage, read fresh: the editor's mode ladder reads the verdict
      // and the stage together, and the evidence poll may be minutes old.
      const [detail, stages] = await Promise.all([
        policyApi.get(policy.ID),
        api.policyEvidence().catch(() => [] as PolicyEvidence[]),
      ]);
      // A device-control rule is edited as one: the policy editor would
      // save its own match and drop the rule it was compiled from.
      if (detail.document.device_control) {
        navigate("/device-control");
        return;
      }
      const stage =
        stages.find((e) => e.policy_id === policy.ID)?.stage ??
        evidenceFor.get(policy.ID)?.stage ??
        "enforce";
      // This used to refuse any policy the form could not round-trip, because
      // the form rebuilt the rule from its own fields and a clause it could
      // not show was a clause it would delete on save. The form now renders
      // every selector the evaluator acts on and carries anything else
      // through untouched, naming it in a notice (lib/policyForm.ts), so
      // opening is always safe.
      setEditing({
        mode: "edit",
        id: policy.ID,
        state: stateFromDetail(detail),
        stage,
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not open the policy",
      );
    }
  };

  // ?edit=<id> opens that policy in the editor on arrival: how a tuning
  // suggestion and an incident's preview link to "the policy editor". Taken
  // out of the address once handled, so a reload does not reopen it.
  const [search, setSearch] = useSearchParams();
  const editLink = search.get("edit");
  const linkedPolicy = editLink
    ? (policies.data ?? []).find((p) => p.ID === editLink)
    : undefined;
  useEffect(() => {
    if (!editLink || !policies.data) return;
    const next = new URLSearchParams(search);
    next.delete("edit");
    setSearch(next, { replace: true });
    if (linkedPolicy && isAdmin) void openEdit(linkedPolicy);
    // openEdit and search are fresh closures every render; the link is
    // handled once, when it and the list are both present.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [editLink, policies.data]);

  // Deliberately not routed through the editor. Disabling a rule is the thing
  // somebody does while work has stopped across a branch network, and it must
  // not be able to change what the rule matches.
  const setEnabled = async (policy: Policy, enabled: boolean) => {
    setError(undefined);
    try {
      await policyApi.setEnabled(policy.ID, enabled);
      changed();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Could not ${enabled ? "enable" : "disable"} the policy`,
      );
    }
  };

  const remove = async (policy: Policy) => {
    setError(undefined);
    try {
      await policyApi.remove(policy.ID);
      changed();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = policies.data ?? [];
  const enabled = rows.filter((p) => p.Enabled).length;

  return (
    <>
      <PageHead
        title="Policies"
        subtitle={`${rows.length} defined · ${enabled} enabled. Changes reach endpoints when you publish.`}
        actions={
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <button
              className={buttonVariants({ variant: "outline" })}
              onClick={() =>
                downloadPolicies().catch((err) =>
                  setError(
                    err instanceof Error ? err.message : "Could not export",
                  ),
                )
              }
              title="Download every policy as one JSON file, to keep in a repository or edit and import."
            >
              Export
            </button>
            {canPublish ? (
              <button className={buttonVariants({ variant: "outline" })} onClick={() => setImporting(true)}>
                Import…
              </button>
            ) : null}
            {isAdmin && editing.mode === "closed" ? (
              <Link className={buttonVariants({ variant: "outline" })} to="/policy-templates">
                From a template
              </Link>
            ) : null}
            {isAdmin && editing.mode === "closed" ? (
              <button
                className={buttonVariants({ variant: "default" })}
                onClick={() => setEditing({ mode: "new" })}
              >
                New policy
              </button>
            ) : null}
          </div>
        }
      />

      {error ? <Notice>{error}</Notice> : null}

      <RolloutLineBar line={rolloutSummary(rollout.data)} />

      <PendingBar
        pending={pending.data}
        error={pending.error}
        preview={impact.preview}
        previewBusy={impact.busy}
        onPreview={impact.run}
        onReview={() => setReviewing(true)}
      />

      {published && isPendingPublish(published.result) ? (
        <Notice tone="warning">
          Sent for approval: this{" "}
          {published.result.speed
            ? `${published.result.speed} publish`
            : "restore"}{" "}
          to <strong>{published.scope}</strong> waits for a second person under{" "}
          <Link to="/change-approvals">Change approvals</Link>. Nothing reaches
          a device until they approve it
          {published.result.speed
            ? ", and it is refused if the policies change before then."
            : "."}
        </Notice>
      ) : published && !isPendingPublish(published.result) ? (
        <Notice tone="success">
          Published <strong>v{published.result.version}</strong>
          {published.result.restored_from
            ? ` (v${published.result.restored_from}'s content)`
            : ""}{" "}
          to <strong>{published.scope}</strong> with{" "}
          {published.result.policy_count}{" "}
          {published.result.policy_count === 1 ? "policy" : "policies"}.{" "}
          {published.result.speed === "cautious"
            ? "It is at the pilot ring now and waits there, as at every ring, for someone to widen it — "
            : published.result.speed === "emergency"
              ? "It moves through the rings without waiting, halting only on unhealthy agents — "
              : "It is at the pilot ring now and widens while the fleet stays healthy — "}
          <Link to="/rollout">follow the rollout</Link>.
          {published.result.superseded
            ? ` v${published.result.superseded}'s rollout stopped where it was.`
            : ""}
        </Notice>
      ) : null}

      {impact.error && !reviewing ? <Notice>{impact.error}</Notice> : null}
      {impact.preview && !reviewing ? (
        <div className="card" style={{ marginBottom: 20 }}>
          <h2 className="card-title">If every enabled policy were in force</h2>
          <ImpactPreview preview={impact.preview} />
        </div>
      ) : null}

      {importing ? (
        <ImportPoliciesSheet
          onClose={() => setImporting(false)}
          onApplied={changed}
        />
      ) : null}

      {reviewing ? (
        <ReviewPublishSheet
          groups={groups.data ?? []}
          bundles={bundles.data ?? []}
          preview={impact.preview}
          previewBusy={impact.busy}
          previewError={impact.error}
          onPreview={impact.run}
          onClose={() => setReviewing(false)}
          onPublished={onPublished}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Editing policies requires an admin role. What is enabled here decides
          what every endpoint enforces.
        </Notice>
      ) : null}

      {editing.mode === "new" ? (
        <PolicyEditor
          initial={emptyEditorState()}
          onSaved={() => {
            setEditing({ mode: "closed" });
            changed();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {editing.mode === "edit" ? (
        <PolicyEditor
          initial={editing.state}
          policyId={editing.id}
          stage={editing.stage}
          onSaved={() => {
            setEditing({ mode: "closed" });
            changed();
          }}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {rows.length > 0 ? (
        <div style={{ marginBottom: 12 }}>
          <Segmented
            kind="tabs"
            label="Policies view"
            value={view}
            onChange={setView}
            options={[
              { value: "list", label: "List" },
              { value: "channels", label: "Channels" },
            ]}
          />
        </div>
      ) : null}

      {policies.loading && !policies.data ? (
        <Loading />
      ) : policies.error ? (
        <Notice>{policies.error}</Notice>
      ) : view === "channels" && rows.length > 0 ? (
        <PolicyChannels
          policies={rows}
          canEdit={isAdmin}
          onOpen={(p) => {
            openEdit(p);
            window.scrollTo({ top: 0, behavior: "smooth" });
          }}
          onUnauthenticated={onUnauthenticated}
          version={
            rows
              .map((p) => `${p.ID}:${p.CurrentVersion}:${p.Enabled}`)
              .join(",") +
            `|${(evidence.data ?? []).map((e) => e.stage).join(",")}`
          }
        />
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No policies yet. Agents are reporting, but nothing is being
              evaluated on them.
            </EmptyState>
          ) : narrow ? (
            <ul
              className="m-0 list-none divide-y divide-border p-0"
              aria-label="Policies"
            >
              {rows.map((policy) => (
                <li
                  key={policy.ID}
                  className="flex min-w-0 flex-col gap-3 p-4"
                  data-testid="policy-card"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-semibold break-words">
                        {policy.Name}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        Order {policy.EvalOrder}
                      </div>
                    </div>
                    <PolicyVersion
                      policy={policy}
                      open={historyFor === policy.ID}
                      onToggle={() => toggleHistory(policy.ID)}
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={policy.Severity} />
                    <PolicyStatusBadge
                      status={pending.data?.policies[policy.ID]}
                      enabled={policy.Enabled}
                    />
                  </div>
                  <StageCell
                    evidence={evidenceFor.get(policy.ID)}
                    canChange={canPublish}
                    onChange={(stage) => setStage(policy, stage)}
                  />
                  {isAdmin ? (
                    <PolicyRowActions
                      policy={policy}
                      onSetEnabled={(on) => setEnabled(policy, on)}
                      onEdit={() => openEdit(policy)}
                      onDelete={() => remove(policy)}
                    />
                  ) : null}
                  {historyFor === policy.ID ? (
                    <div
                      className="-mx-4 -mb-4 min-w-0 overflow-x-auto px-4 py-3"
                      style={{ background: "var(--wash)" }}
                    >
                      <PolicyVersionHistory
                        policyId={policy.ID}
                        onUnauthenticated={onUnauthenticated}
                      />
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <table>
              <thead>
                <tr>
                  <th className="num">Order</th>
                  <th>Name</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Stage</th>
                  <th className="num">Version</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((policy) => (
                  <Fragment key={policy.ID}>
                    <tr>
                      <td className="num">{policy.EvalOrder}</td>
                      <td className="cell-text">{policy.Name}</td>
                      <td>
                        <SeverityBadge severity={policy.Severity} />
                      </td>
                      <td>
                        <PolicyStatusBadge
                          status={pending.data?.policies[policy.ID]}
                          enabled={policy.Enabled}
                        />
                      </td>
                      <td className="stage-cell">
                        <StageCell
                          evidence={evidenceFor.get(policy.ID)}
                          canChange={canPublish}
                          onChange={(stage) => setStage(policy, stage)}
                        />
                      </td>
                      <td className="num">
                        <PolicyVersion
                          policy={policy}
                          open={historyFor === policy.ID}
                          onToggle={() => toggleHistory(policy.ID)}
                        />
                      </td>
                      {isAdmin ? (
                        <td>
                          <PolicyRowActions
                            policy={policy}
                            onSetEnabled={(on) => setEnabled(policy, on)}
                            onEdit={() => openEdit(policy)}
                            onDelete={() => remove(policy)}
                          />
                        </td>
                      ) : null}
                    </tr>
                    {historyFor === policy.ID ? (
                      <tr>
                        <td
                          colSpan={isAdmin ? 7 : 6}
                          style={{ background: "var(--wash)" }}
                        >
                          <PolicyVersionHistory
                            policyId={policy.ID}
                            onUnauthenticated={onUnauthenticated}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <p className="tile-note" style={{ marginTop: 16 }}>
        Enabling, editing or disabling a policy — or saving a custom detector,
        fingerprint, dataset or label — changes nothing on an endpoint until it
        is published. Each publish starts at the pilot ring and widens ring by
        ring on the <Link to="/rollout">Rollout</Link> page.
      </p>

      <PublishedVersions
        bundles={bundles}
        groups={groups.data ?? []}
        pending={pending.data}
        canRestore={canPublish}
        onRestored={onPublished}
        onUnauthenticated={onUnauthenticated}
      />
    </>
  );
}

/** Below this width the policies list is cards, not a table. */
export const POLICY_CARDS_QUERY = "(max-width: 639.98px)";

/** The published version as a chip, and the button that shows its history. */
function PolicyVersion({
  policy,
  open,
  onToggle,
}: {
  policy: Policy;
  open: boolean;
  onToggle: () => void;
}) {
  if (policy.CurrentVersion <= 0) return <>—</>;
  // The version is a label (a chip); the history is the link-style button
  // beside it.
  return (
    <span className="inline-flex items-center gap-1">
      <Badge variant="neutral" className="tabular-nums">
        v{policy.CurrentVersion}
      </Badge>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            className={buttonVariants({
              variant: "link",
              size: "sm",
            })}
            aria-expanded={open}
            aria-label={`Version history of ${policy.Name}`}
            onClick={onToggle}
          >
            History
          </button>
        </TooltipTrigger>
        <TooltipContent>
          Show every version this policy has published.
        </TooltipContent>
      </Tooltip>
    </span>
  );
}

/** Enable or disable, Edit, and the ⋯ menu, for one policy. */
function PolicyRowActions({
  policy,
  onSetEnabled,
  onEdit,
  onDelete,
}: {
  policy: Policy;
  onSetEnabled: (enabled: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  return (
    <div style={{ display: "flex", gap: 6 }}>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={() => onSetEnabled(!policy.Enabled)}
        title={
          policy.Enabled
            ? "Stop this rule firing. The rule text is not changed and no new version is published."
            : "Turn this rule on. It reaches endpoints when you publish."
        }
      >
        {policy.Enabled ? "Disable" : "Enable"}
      </button>
      <button
        className={buttonVariants({ variant: "outline", size: "sm" })}
        onClick={onEdit}
      >
        Edit
      </button>
      <PolicyRowMenu name={policy.Name} onDelete={onDelete} />
    </div>
  );
}

/**
 * The rarer row actions behind one ⋯ button (C5). Delete used to be an
 * outline button whose text had 1.1:1 contrast; here it is a menu item in
 * the danger text colour, and the filled red appears only in the confirm.
 */
export function PolicyRowMenu({
  name,
  onDelete,
}: {
  name: string;
  onDelete: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            aria-label={`More actions for ${name}`}
            title="More actions for this policy, including Delete."
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem
            variant="destructive"
            title="Delete this policy. Devices keep enforcing it until the next publish."
            onSelect={() => setConfirming(true)}
          >
            Delete…
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{name}”?</AlertDialogTitle>
            <AlertDialogDescription>
              The policy is removed from this list now. Devices keep enforcing
              it until the next publish.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={onDelete}>
              Delete policy
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

/** A policy's stage, what it has done there, and -- for someone who may
 *  publish -- the control that moves it on. Moving it is an unpublished
 *  change like any edit: it reaches devices with the next publish. */
function StageCell({
  evidence,
  canChange,
  onChange,
}: {
  evidence: PolicyEvidence | undefined;
  canChange: boolean;
  onChange: (stage: PolicyStage) => void;
}) {
  const stage = evidence?.stage ?? "enforce";
  const badge = stageBadge(stage);
  const line = evidenceLine(evidence);
  return (
    <div className="stage-stack">
      {canChange ? (
        <select
          className="input input-compact"
          value={stage}
          aria-label="Stage"
          title={STAGE_INFO[stage].short}
          onChange={(e) => onChange(e.target.value as PolicyStage)}
        >
          {STAGES.map((s) => (
            <option key={s} value={s}>
              {STAGE_INFO[s].label}
            </option>
          ))}
        </select>
      ) : (
        <Badge className="badge" data-tone={badge.tone} title={badge.title}>
          <span className="badge-dot" aria-hidden="true" />
          {badge.label}
        </Badge>
      )}
      {line ? <span className="tile-note stage-evidence">{line}</span> : null}
    </div>
  );
}

/** A policy's place in the publish lifecycle. Until the pending read lands,
 *  the plain enabled flag, so the column is never empty. */
function PolicyStatusBadge({
  status,
  enabled,
}: {
  status: Parameters<typeof policyStatus>[0];
  enabled: boolean;
}) {
  if (!status)
    return enabled ? (
      <span>enabled</span>
    ) : (
      <span className="muted">disabled</span>
    );
  const b = policyStatus(status);
  const badge = (
    <Badge
      className={b.title ? "badge cursor-help" : "badge"}
      data-tone={b.tone}
      tabIndex={b.title ? 0 : undefined}
    >
      <span className="badge-dot" aria-hidden="true" />
      {b.label}
    </Badge>
  );
  return b.title ? <Hint text={b.title}>{badge}</Hint> : badge;
}

/** Where the last publish is, in one line, with the way to the detail. */
function RolloutLineBar({ line }: { line: RolloutLine | undefined }) {
  if (!line) return null;
  return (
    <div className="rollout-line" data-tone={line.tone}>
      <Badge className="badge" data-tone={line.tone}>
        <span className="badge-dot" aria-hidden="true" />
        {line.label}
      </Badge>
      <span className="rollout-line-text">{line.text}</span>
      <Link to="/rollout">Publish &amp; rollout →</Link>
    </div>
  );
}
