import { useEffect, useState, type FormEvent } from "react";
import { ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { ConfirmButton, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip } from "@/components/ui/status-chip";
import {
  LABEL_SOURCE_LABEL,
  classificationApi,
  type ClassificationRule,
  type FileLabel,
  type LabelChange,
} from "../lib/policyContext";
import { splitList } from "./PolicyContextSettings";

const CARD = "min-w-0 rounded-lg border border-border bg-card p-5 shadow-sm";
const LABEL = "text-[13px] font-medium text-foreground";
const NOTE = "m-0 text-[12.5px] leading-normal text-foreground-secondary";

function errorText(err: unknown, fallback: string): string {
  return err instanceof ApiError ? err.message : fallback;
}

function when(t?: string): string {
  return t ? new Date(t).toLocaleString() : "—";
}

/**
 * Settings › Classification (PRD 1.4): label inheritance and review period,
 * rules that label files by who or what wrote them, labels due for review,
 * and the label history of a file.
 */
export function Classification({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Classification"
        description="How labels are assigned beyond content, how long a label set by hand stands before review, and every change to a file's label."
      />
      <SettingsCard canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      <RulesCard canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      <ReviewsCard canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      <HistoryCard />
    </div>
  );
}

function SettingsCard({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const loaded = useAsync(() => classificationApi.settings(), [], {
    onUnauthenticated,
  });
  const [inherit, setInherit] = useState(false);
  const [days, setDays] = useState("");
  const [msg, setMsg] = useState<
    { tone: "error" | "success"; text: string } | undefined
  >();
  useEffect(() => {
    if (!loaded.data) return;
    setInherit(loaded.data.label_inheritance);
    setDays(loaded.data.review_days ? String(loaded.data.review_days) : "");
  }, [loaded.data]);

  const save = async () => {
    setMsg(undefined);
    try {
      await classificationApi.saveSettings({
        label_inheritance: inherit,
        review_days: days ? Number(days) : null,
      });
      setMsg({
        tone: "success",
        text: "Saved. Devices pick up label inheritance with the next published bundle.",
      });
      loaded.reload();
    } catch (err) {
      setMsg({ tone: "error", text: errorText(err, "Not saved.") });
    }
  };

  return (
    <section className={CARD} aria-labelledby="cls-settings">
      <h2 id="cls-settings" className="mt-0 text-[15px] font-semibold">
        Lifecycle
      </h2>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          disabled={!canEdit}
          checked={inherit}
          onChange={(e) => setInherit(e.target.checked)}
        />
        <span>
          A copy keeps the higher label
          <span className={`${NOTE} block`}>
            When a device sees a file with the same content as a file it saw
            labelled by hand or by a rule -- a copy on a USB stick, a share, an
            upload -- the copy keeps that label if it is higher than its own.
          </span>
        </span>
      </label>
      <label className={`${LABEL} mt-3 block max-w-xs`}>
        Review a label set by hand after (days)
        <Input
          type="number"
          min={1}
          max={1825}
          disabled={!canEdit}
          value={days}
          placeholder="No review"
          onChange={(e) => setDays(e.target.value)}
        />
      </label>
      <p className={`${NOTE} mt-2`}>
        Lowering a label always needs a justification.{" "}
        {loaded.data?.downgrade_approval
          ? "This workspace also needs a second person to approve it."
          : "A second person approves it only when Lower a file's label is turned on under Change approvals."}
      </p>
      {canEdit ? (
        <Button type="button" className="mt-3" onClick={() => void save()}>
          Save
        </Button>
      ) : null}
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
    </section>
  );
}

function RulesCard({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const rules = useAsync(() => classificationApi.rules(), [], {
    onUnauthenticated,
  });
  const [name, setName] = useState("");
  const [label, setLabel] = useState("CONFIDENTIAL");
  const [users, setUsers] = useState("");
  const [groups, setGroups] = useState("");
  const [processes, setProcesses] = useState("");
  const [error, setError] = useState<string | undefined>();

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    // The server's own checks, said before the request.
    if (!name.trim()) {
      setError("Give the rule a name.");
      return;
    }
    if (!label.trim()) {
      setError("Name the label the rule sets, such as CONFIDENTIAL.");
      return;
    }
    if (
      splitList(users).length +
        splitList(groups).length +
        splitList(processes).length ===
      0
    ) {
      setError(
        "Name at least one user, directory group or application: a rule with none would label nothing.",
      );
      return;
    }
    try {
      await classificationApi.saveRule({
        name: name.trim(),
        label,
        users: splitList(users),
        groups: splitList(groups),
        processes: splitList(processes),
        enabled: true,
      });
      setName("");
      setUsers("");
      setGroups("");
      setProcesses("");
      rules.reload();
    } catch (err) {
      setError(errorText(err, "The rule was not saved."));
    }
  };
  const toggle = async (r: ClassificationRule) => {
    try {
      await classificationApi.saveRule({ ...r, enabled: !r.enabled });
      rules.reload();
    } catch (err) {
      setError(errorText(err, "The rule was not changed."));
    }
  };
  const remove = async (r: ClassificationRule) => {
    try {
      await classificationApi.deleteRule(r.id);
      rules.reload();
    } catch (err) {
      setError(errorText(err, "The rule was not removed."));
    }
  };

  return (
    <section className={CARD} aria-labelledby="cls-rules">
      <h2 id="cls-rules" className="mt-0 text-[15px] font-semibold">
        Classify by who or what wrote the file
      </h2>
      <p className={NOTE}>
        A rule raises the label of a file created, saved or renamed by the
        people, directory groups (departments) or applications it names. Several
        kinds in one rule must all match. A label only ever goes up.
      </p>
      <table className="mt-3 w-full text-sm">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th>Name</th>
            <th>Label</th>
            <th>Applies to</th>
            <th>State</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(rules.data ?? []).map((r) => (
            <tr key={r.id}>
              <td>{r.name}</td>
              <td>{r.label}</td>
              <td>
                {[
                  ...r.users,
                  ...r.groups.map((g) => `group ${g}`),
                  ...r.processes,
                ].join(", ")}
              </td>
              <td>{r.enabled ? "On" : "Off"}</td>
              <td className="flex gap-2">
                {canEdit ? (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void toggle(r)}
                    >
                      {r.enabled ? "Turn off" : "Turn on"}
                    </Button>
                    <ConfirmButton
                      label="Remove"
                      armedLabel="Confirm remove"
                      danger
                      onConfirm={() => void remove(r)}
                    />
                  </>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {(rules.data ?? []).length === 0 ? (
        <p className={NOTE}>No rules yet.</p>
      ) : null}
      {canEdit ? (
        <form
          className="mt-4 grid gap-2 sm:grid-cols-2"
          onSubmit={(e) => void add(e)}
          aria-label="New classification rule"
        >
          <Input
            aria-label="Rule name"
            placeholder="Finance documents"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Input
            aria-label="Label"
            placeholder="CONFIDENTIAL"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
          <Input
            aria-label="Users"
            placeholder="cfo@acme.in"
            value={users}
            onChange={(e) => setUsers(e.target.value)}
          />
          <Input
            aria-label="Directory group ids"
            placeholder="Directory group ids"
            value={groups}
            onChange={(e) => setGroups(e.target.value)}
          />
          <Input
            aria-label="Processes"
            placeholder="acad.exe, excel.exe"
            value={processes}
            onChange={(e) => setProcesses(e.target.value)}
          />
          <Button type="submit">Add rule</Button>
        </form>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
    </section>
  );
}

function ReviewsCard({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const reviews = useAsync(() => classificationApi.reviews(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const keep = async (l: FileLabel) => {
    setError(undefined);
    const next = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
    try {
      await classificationApi.review(l.id, next, "kept after review");
      reviews.reload();
    } catch (err) {
      setError(errorText(err, "The review was not recorded."));
    }
  };
  const labels = reviews.data?.labels ?? [];
  return (
    <section className={CARD} aria-labelledby="cls-reviews">
      <h2 id="cls-reviews" className="mt-0 text-[15px] font-semibold">
        Labels due for review{" "}
        {reviews.data?.expired ? (
          <StatusChip variant="tint" tone="warning">
            {reviews.data.expired} expired
          </StatusChip>
        ) : null}
      </h2>
      <p className={NOTE}>
        An expired label is flagged for reassessment; it stays in force until
        someone keeps it or changes it.
      </p>
      {labels.length === 0 ? (
        <p className={NOTE}>No label has a review date.</p>
      ) : (
        <ul className="m-0 mt-3 flex list-none flex-col gap-2 p-0">
          {labels.map((l) => (
            <li
              key={l.id}
              className="flex flex-wrap items-center gap-2 text-sm"
            >
              <span className="font-medium">{l.label}</span>
              <span className="break-all">{l.path}</span>
              <span className="text-muted-foreground">{l.hostname}</span>
              <span className="text-muted-foreground">
                due {when(l.review_due_at)}
              </span>
              {l.expired ? (
                <StatusChip variant="tint" tone="warning">
                  Needs reassessment
                </StatusChip>
              ) : null}
              {canEdit ? (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => void keep(l)}
                >
                  Keep for 90 days
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {error ? <Notice tone="error">{error}</Notice> : null}
    </section>
  );
}

/** The history of one file's label, by device and path or by content hash. */
export function HistoryCard() {
  const [device, setDevice] = useState("");
  const [path, setPath] = useState("");
  const [sha, setSha] = useState("");
  const [rows, setRows] = useState<LabelChange[] | undefined>();
  const [error, setError] = useState<string | undefined>();
  const look = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    try {
      const res = await classificationApi.history({
        device_id: device.trim(),
        path: path.trim(),
        sha256: sha.trim(),
      });
      setRows(res.history);
    } catch (err) {
      setError(errorText(err, "The history could not be read."));
    }
  };
  return (
    <section className={CARD} aria-labelledby="cls-history">
      <h2 id="cls-history" className="mt-0 text-[15px] font-semibold">
        Label history
      </h2>
      <p className={NOTE}>
        Every change to a file&apos;s label: from what a device reported, and
        from labels set or reviewed in the console with who and why. Search by
        device and path, or by content hash for every copy of the same bytes.
      </p>
      <form
        className="mt-3 grid gap-2 sm:grid-cols-[1fr_2fr_1fr_auto]"
        onSubmit={(e) => void look(e)}
        aria-label="Find label history"
      >
        <Input
          aria-label="Device id"
          placeholder="Device id"
          value={device}
          onChange={(e) => setDevice(e.target.value)}
        />
        <Input
          aria-label="Path"
          placeholder="C:\\Users\\…\\plan.docx"
          value={path}
          onChange={(e) => setPath(e.target.value)}
        />
        <Input
          aria-label="SHA-256"
          placeholder="SHA-256"
          value={sha}
          onChange={(e) => setSha(e.target.value)}
        />
        <Button type="submit">Show history</Button>
      </form>
      {error ? <Notice tone="error">{error}</Notice> : null}
      {rows ? (
        rows.length === 0 ? (
          <p className={`${NOTE} mt-3`}>
            No label changes recorded for that file.
          </p>
        ) : (
          <table className="mt-3 w-full text-sm" aria-label="Label changes">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th>When</th>
                <th>File</th>
                <th>Change</th>
                <th>Why</th>
                <th>By</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((h) => (
                <tr key={h.id}>
                  <td>{when(h.occurred_at)}</td>
                  <td className="break-all">
                    {h.hostname ? `${h.hostname}: ` : ""}
                    {h.path}
                  </td>
                  <td>
                    {h.from_label ? `${h.from_label} → ` : ""}
                    {h.to_label || "no label"}
                  </td>
                  <td>
                    {LABEL_SOURCE_LABEL[h.source] ?? h.source}
                    {h.inherited_from ? ` (from ${h.inherited_from})` : ""}
                    {h.justification ? `: ${h.justification}` : ""}
                  </td>
                  <td>{h.actor}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )
      ) : null}
    </section>
  );
}
