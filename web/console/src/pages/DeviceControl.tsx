import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  api,
  policyApi,
  type DeviceGroup,
  type PolicyStage,
  type SessionInfo,
} from "../lib/api";
import {
  ACTION_HINTS,
  ACTION_LABELS,
  CLASSES,
  EXPIRY_CHOICES,
  canExpire,
  EXPIRY_HINT,
  deviceControlApi,
  describeExpiry,
  describeExpiryAt,
  stageNote,
  describeMatch,
  describeScope,
  emptyForm,
  enforcedOn,
  formFromRule,
  insertionIndex,
  moveRule,
  prefillFromQuery,
  shadowedBy,
  toPolicyInput,
  toRule,
  validateForm,
  withAction,
  type DeviceAction,
  type DeviceControlRule,
  type AllowPrefill,
  type DeviceMatchKind,
  type DeviceRuleForm,
  type ExpiryChoice,
} from "../lib/deviceControl";
import {
  OSES,
  deviceControlRows,
  deviceLevel,
  outcomeTone,
  type DeviceLevel,
} from "../lib/enforcement";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";

/**
 * Device control: rules for USB storage and printers, and -- kept from
 * before -- the honest per-system table of what the agent can stop and what
 * it can only record. Each rule says, per system, whether it is carried out
 * there, read from the same table (lib/enforcement.ts), so a rule never
 * promises a block the endpoint cannot make.
 *
 * A rule is an ordinary policy (lib/deviceControl.ts): it is published,
 * rolled out and simulated with the rest. A new rule starts in the stage
 * picked on the form: Simulate, or for "Allow this USB device" the stage of
 * the device rule that stopped the stick.
 */
const LEVEL: Record<DeviceLevel, { label: string; tone: string }> = {
  block: { label: "Can block", tone: "good" },
  record: { label: "Records only", tone: "warning" },
  none: { label: "Not yet", tone: "neutral" },
};

const STAGE_LABELS: Record<PolicyStage, string> = {
  simulate: "Simulate",
  notify: "Notify",
  enforce: "Enforce",
};

const STAGE_HINT =
  "Simulate records what the rule would do and changes nothing, Notify warns the person and lets them carry on, and Enforce applies it; you can change it later from the list.";

const MATCH_KINDS: { value: DeviceMatchKind; label: string }[] = [
  { value: "any_removable", label: "Any removable storage" },
  { value: "class", label: "Device class" },
  { value: "vid_pid", label: "Vendor and product id" },
  { value: "serial", label: "One device (serial)" },
];

const ACTIONS: DeviceAction[] = [
  "allow",
  "read_only",
  "block",
  "encrypted_only",
];

type Editing =
  | { mode: "closed" }
  | { mode: "new"; form: DeviceRuleForm; prefill?: AllowPrefill }
  | { mode: "edit"; rule: DeviceControlRule; form: DeviceRuleForm };

export function DeviceControl({
  session,
  onUnauthenticated,
}: {
  session?: SessionInfo;
  onUnauthenticated?: () => void;
}) {
  const isAdmin = session?.role === "owner" || session?.role === "admin";
  const rules = useAsync(() => deviceControlApi.rules(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const location = useLocation();
  const navigate = useNavigate();

  // "Allow this USB device" from an event or an incident lands here with
  // the stick, the computer's group and the deciding policy in the query
  // string. Once the rules and groups are in (the scope and stage are read
  // against them), open the prefilled rule once, then drop the query so a
  // reload does not open it again.
  const rulesReady = rules.data !== undefined || rules.error !== undefined;
  const groupsReady = !groups.loading;
  useEffect(() => {
    if (!rulesReady || !groupsReady) return;
    const prefilled = prefillFromQuery(
      location.search,
      rules.data ?? [],
      (groups.data ?? []).map((g) => g.ID),
    );
    if (!prefilled) return;
    if (isAdmin)
      setEditing({ mode: "new", form: prefilled.form, prefill: prefilled });
    else
      setError(
        "Only an administrator can add a device rule. Ask one to allow this USB device.",
      );
    navigate("/device-control", { replace: true });
  }, [
    location.search,
    isAdmin,
    navigate,
    rulesReady,
    groupsReady,
    rules.data,
    groups.data,
  ]);

  const list = rules.data ?? [];
  const groupList: DeviceGroup[] = groups.data ?? [];
  const groupName = (id: string) => groupList.find((g) => g.ID === id)?.Name;

  const run = async (what: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await what();
      if (done) setNote(done);
      rules.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
      rules.reload();
    } finally {
      setBusy(false);
    }
  };

  const save = (form: DeviceRuleForm) => {
    if (editing.mode === "edit") {
      const r = editing.rule;
      return run(async () => {
        await policyApi.update(
          r.policy_id,
          toPolicyInput(form, r.eval_order, r.enabled),
        );
        setEditing({ mode: "closed" });
      }, `Saved "${form.name.trim()}". Takes effect after the next publish.`);
    }
    return run(
      async () => {
        const at = insertionIndex(list, toRule(form));
        // Created switched off, moved to its stage, then switched on: never
        // a moment where a publish could pick it up in another stage.
        const created = await policyApi.create(
          toPolicyInput(form, 1000 + list.length * 10, false),
        );
        await api.setPolicyStage(created.ID, form.stage, "device control");
        await policyApi.setEnabled(created.ID, true);
        const ids = list.map((r) => r.policy_id);
        ids.splice(at, 0, created.ID);
        await deviceControlApi.reorder(ids);
        setEditing({ mode: "closed" });
      },
      `Added "${form.name.trim()}" in ${STAGE_LABELS[form.stage]}. Takes effect after the next publish.` +
        (form.stage === "enforce"
          ? ""
          : " Move it to Enforce when the simulation looks right."),
    );
  };

  const move = (id: string, by: -1 | 1) =>
    run(() =>
      deviceControlApi.reorder(
        moveRule(
          list.map((r) => r.policy_id),
          id,
          by,
        ),
      ),
    );

  if (rules.loading && !rules.data) return <Loading />;
  const now = new Date();

  return (
    <>
      <PageHead
        title="Device control"
        subtitle="Which USB storage and printers can be used, and how. Rules are checked top to bottom; the first rule that matches a device decides."
        actions={
          isAdmin && editing.mode === "closed" ? (
            <button
              className={buttonVariants({ variant: "default" })}
              onClick={() => setEditing({ mode: "new", form: emptyForm() })}
            >
              New rule
            </button>
          ) : undefined
        }
      />
      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}
      {rules.error ? <Notice>{rules.error}</Notice> : null}

      {editing.mode !== "closed" ? (
        <RuleForm
          key={editing.mode === "edit" ? editing.rule.policy_id : "new"}
          initial={editing.form}
          isNew={editing.mode === "new"}
          prefill={editing.mode === "new" ? editing.prefill : undefined}
          busy={busy}
          groups={groupList}
          onSave={save}
          onCancel={() => setEditing({ mode: "closed" })}
        />
      ) : null}

      {list.length === 0 ? (
        <EmptyState>
          No device rules yet. Every device is allowed and recorded.
          {isAdmin
            ? " Add a rule to make USB storage read-only or blocked."
            : ""}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table className="table-cards">
            <caption className="sr-only">
              Device rules, in the order they are checked
            </caption>
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">Rule</th>
                <th scope="col">Match</th>
                <th scope="col">Action</th>
                <th scope="col">Applies to</th>
                <th scope="col">Stage</th>
                <th scope="col">Enforced on</th>
                {isAdmin ? <th scope="col">Order</th> : null}
              </tr>
            </thead>
            <tbody>
              {list.map((r, i) => {
                const shadow = shadowedBy(list, i, now);
                const on = enforcedOn(r.rule);
                const expiry = describeExpiry(r.rule, now);
                return (
                  <tr key={r.policy_id}>
                    <td data-label="#" className="muted">
                      {i + 1}
                    </td>
                    <th scope="row" data-label="Rule">
                      {r.name}
                      {!r.enabled ? (
                        <div className="tile-note">switched off</div>
                      ) : null}
                      {expiry ? (
                        <div className="tile-note">{expiry}</div>
                      ) : null}
                      {shadow ? (
                        <div className="tile-note attention">
                          Never reached for these devices: "{shadow.name}" above
                          matches them first.
                        </div>
                      ) : null}
                      {isAdmin ? (
                        <div className="filters" style={{ marginBottom: 0 }}>
                          <button
                            type="button"
                            className={buttonVariants({
                              variant: "outline",
                              size: "sm",
                            })}
                            disabled={busy}
                            onClick={() =>
                              setEditing({
                                mode: "edit",
                                rule: r,
                                form: formFromRule(r.name, r.rule),
                              })
                            }
                          >
                            Edit
                          </button>
                          <Switch
                            checked={r.enabled}
                            disabled={busy}
                            label="On"
                            onChange={(on) =>
                              run(() => policyApi.setEnabled(r.policy_id, on))
                            }
                          />
                          <ConfirmButton
                            label="Delete"
                            className={buttonVariants({
                              variant: "outline",
                              size: "sm",
                            })}
                            disabled={busy}
                            onConfirm={() =>
                              run(
                                () => policyApi.remove(r.policy_id),
                                `Deleted "${r.name}". Devices keep it until the next publish.`,
                              )
                            }
                          />
                        </div>
                      ) : null}
                    </th>
                    <td data-label="Match">{describeMatch(r.rule)}</td>
                    <td data-label="Action">
                      <Badge
                        className="badge"
                        data-tone={
                          r.rule.action === "allow" ? "good" : "warning"
                        }
                      >
                        {ACTION_LABELS[r.rule.action]}
                      </Badge>
                    </td>
                    <td data-label="Applies to" className="muted">
                      {describeScope(r.rule, groupName)}
                    </td>
                    <td data-label="Stage">
                      {isAdmin ? (
                        <select
                          className="input"
                          aria-label={`Stage of ${r.name}`}
                          value={r.stage}
                          disabled={busy}
                          onChange={(e) =>
                            run(
                              () =>
                                api.setPolicyStage(
                                  r.policy_id,
                                  e.target.value as PolicyStage,
                                  "device control",
                                ),
                              "Stage changed. It reaches devices at the next publish.",
                            )
                          }
                        >
                          {(["simulate", "notify", "enforce"] as const).map(
                            (s) => (
                              <option key={s} value={s}>
                                {STAGE_LABELS[s]}
                              </option>
                            ),
                          )}
                        </select>
                      ) : (
                        STAGE_LABELS[r.stage]
                      )}
                    </td>
                    <td data-label="Enforced on">
                      {OSES.map((os) => (
                        <div key={os}>
                          <Badge
                            className="badge"
                            data-tone={outcomeTone(on[os].outcome)}
                          >
                            {on[os].text}
                          </Badge>
                        </div>
                      ))}
                    </td>
                    {isAdmin ? (
                      <td data-label="Order">
                        <button
                          type="button"
                          className={buttonVariants({
                            variant: "outline",
                            size: "sm",
                          })}
                          aria-label={`Move ${r.name} up`}
                          disabled={busy || i === 0}
                          onClick={() => move(r.policy_id, -1)}
                        >
                          ↑
                        </button>{" "}
                        <button
                          type="button"
                          className={buttonVariants({
                            variant: "outline",
                            size: "sm",
                          })}
                          aria-label={`Move ${r.name} down`}
                          disabled={busy || i === list.length - 1}
                          onClick={() => move(r.policy_id, 1)}
                        >
                          ↓
                        </button>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="tile-note">
        Changes reach devices when they are published from{" "}
        <Link to="/policies">Policies</Link>. A rule in Simulate records what it
        would do and stops nothing, and an Allow in Simulate does not yet exempt
        its devices from the rules below it. Rules about sensitive data still
        apply to an allowed device.
      </p>

      <h2 className="section-title">What each system can do today</h2>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">
            Enforcement by channel and operating system
          </caption>
          <thead>
            <tr>
              <th scope="col">Channel</th>
              <th scope="col">Windows</th>
              <th scope="col">macOS</th>
              <th scope="col">Linux</th>
              <th scope="col">Notes</th>
            </tr>
          </thead>
          <tbody>
            {deviceControlRows().map((r) => (
              <tr key={r.channel}>
                <th scope="row">{r.what}</th>
                {OSES.map((os) => {
                  const l = deviceLevel(r[os]);
                  return (
                    <td key={os}>
                      <Badge className="badge" data-tone={LEVEL[l].tone}>
                        {LEVEL[l].label}
                      </Badge>
                    </td>
                  );
                })}
                <td className="muted">{r.note}</td>
              </tr>
            ))}
            <tr>
              <th scope="row">Encrypted-drive detection</th>
              <td>
                <Badge className="badge" data-tone="warning">
                  Records only
                </Badge>
              </td>
              <td>
                <Badge className="badge" data-tone="neutral">
                  Not yet
                </Badge>
              </td>
              <td>
                <Badge className="badge" data-tone="good">
                  Can block
                </Badge>
              </td>
              <td className="muted">
                Linux reads LUKS from the kernel; Windows asks BitLocker; macOS
                reads diskutil once its agent ships. Hardware-encrypted sticks
                cannot be told apart from plain ones: allow those by vendor and
                product id.
              </td>
            </tr>
            <tr>
              <th scope="row">Print watermark (user and time)</th>
              <td>
                <Badge className="badge" data-tone="neutral">
                  Not yet
                </Badge>
              </td>
              <td>
                <Badge className="badge" data-tone="neutral">
                  Not yet
                </Badge>
              </td>
              <td>
                <Badge className="badge" data-tone="neutral">
                  Not yet
                </Badge>
              </td>
              <td className="muted">
                Designed, not available: stamping a page needs the Windows print
                shim, which does not exist yet. No page is watermarked today.
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="tile-note">
        macOS: the agent is not yet available. Windows blocking for USB, print
        and file copy arrives with the signed driver; until then those channels
        are recorded, never silently skipped.
      </p>
    </>
  );
}

function RuleForm({
  initial,
  isNew,
  prefill,
  busy,
  groups,
  onSave,
  onCancel,
}: {
  initial: DeviceRuleForm;
  isNew: boolean;
  prefill?: AllowPrefill;
  busy: boolean;
  groups: DeviceGroup[];
  onSave: (f: DeviceRuleForm) => void;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<DeviceRuleForm>(initial);
  const [touched, setTouched] = useState(false);
  const set = <K extends keyof DeviceRuleForm>(k: K, v: DeviceRuleForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const errors = validateForm(form);
  const valid = Object.keys(errors).length === 0;
  const show = (k: keyof typeof errors) =>
    touched && errors[k] ? (
      <p className="tile-note attention" role="alert">
        {errors[k]}
      </p>
    ) : null;
  const printer = form.kind === "class" && form.cls === "printer";
  const on = enforcedOn(toRule(form));

  return (
    <form
      className="card"
      style={{ marginBottom: 20 }}
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (valid) onSave(form);
      }}
    >
      <h2 className="card-title">
        {isNew ? "New device rule" : `Edit ${initial.name}`}
      </h2>
      <div className="field">
        <label htmlFor="dc-name">Name</label>
        <Input
          id="dc-name"
          value={form.name}
          maxLength={200}
          onChange={(e) => set("name", e.target.value)}
          placeholder="USB storage is read-only"
        />
        {show("name")}
      </div>
      <div className="onboarding-fields">
        <div className="field">
          <label htmlFor="dc-kind">Match</label>
          <select
            id="dc-kind"
            className="input"
            value={form.kind}
            onChange={(e) => set("kind", e.target.value as DeviceMatchKind)}
          >
            {MATCH_KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </select>
        </div>
        {form.kind === "class" ? (
          <div className="field">
            <label htmlFor="dc-class">Class</label>
            <select
              id="dc-class"
              className="input"
              value={form.cls}
              onChange={(e) =>
                set("cls", e.target.value as DeviceRuleForm["cls"])
              }
            >
              {CLASSES.map((c) => (
                <option key={c.value} value={c.value} disabled={!c.available}>
                  {c.label}
                  {c.available ? "" : " (not seen yet)"}
                </option>
              ))}
            </select>
            <p className="tile-note">
              {CLASSES.find((c) => c.value === form.cls)?.note}
            </p>
            {show("cls")}
          </div>
        ) : null}
        {form.kind === "vid_pid" ? (
          <>
            <div className="field">
              <label htmlFor="dc-vid">Vendor id</label>
              <Input
                id="dc-vid"
                className="input mono"
                value={form.vid}
                placeholder="0781"
                onChange={(e) => set("vid", e.target.value)}
              />
              {show("vid")}
            </div>
            <div className="field">
              <label htmlFor="dc-pid">Product id (optional)</label>
              <Input
                id="dc-pid"
                className="input mono"
                value={form.pid}
                placeholder="every product"
                onChange={(e) => set("pid", e.target.value)}
              />
              {show("pid")}
            </div>
          </>
        ) : null}
        {form.kind === "serial" ? (
          <div className="field">
            <label htmlFor="dc-serial">Serial</label>
            <Input
              id="dc-serial"
              className="input mono"
              value={form.serial}
              onChange={(e) => set("serial", e.target.value)}
            />
            <p className="tile-note">
              The device's hardware serial. A device that reports none is
              identified by its volume serial on Windows, which changes when the
              stick is reformatted.
            </p>
            {show("serial")}
          </div>
        ) : null}
      </div>
      <div className="onboarding-fields">
        <div className="field">
          <label htmlFor="dc-action">Action</label>
          <select
            id="dc-action"
            className="input"
            value={form.action}
            onChange={(e) =>
              setForm((f) => withAction(f, e.target.value as DeviceAction))
            }
          >
            {ACTIONS.map((a) => (
              <option
                key={a}
                value={a}
                disabled={
                  printer && (a === "read_only" || a === "encrypted_only")
                }
              >
                {ACTION_LABELS[a]}
              </option>
            ))}
          </select>
          <p className="tile-note">{ACTION_HINTS[form.action]}</p>
          {show("action")}
        </div>
        <div className="field">
          <label htmlFor="dc-group">Applies to</label>
          <select
            id="dc-group"
            className="input"
            value={form.group}
            onChange={(e) => set("group", e.target.value)}
          >
            <option value="">All devices</option>
            {groups.map((g) => (
              <option key={g.ID} value={g.ID}>
                {g.Name}
              </option>
            ))}
          </select>
          {prefill ? (
            <p className="tile-note">
              {prefill.groupFromDevice
                ? "Set to the group of the computer in the event."
                : "All devices: the computer in the event is in no device group."}
            </p>
          ) : null}
          {form.group ? (
            <p className="tile-note">
              The group's members are read when the rule is published; a device
              that joins later is covered from the next publish.
            </p>
          ) : null}
        </div>
      </div>
      <div className="onboarding-fields">
        {canExpire(form.action) ? (
          <div className="field">
            <label htmlFor="dc-expiry">Expires</label>
            <Hint text={EXPIRY_HINT}>
              <select
                id="dc-expiry"
                className="input"
                value={form.expiry}
                onChange={(e) => set("expiry", e.target.value as ExpiryChoice)}
              >
                {form.expiresAt ? (
                  <option value="keep">
                    {describeExpiryAt(form.expiresAt, new Date())}
                  </option>
                ) : null}
                {EXPIRY_CHOICES.map((c) => (
                  <option key={c.value} value={c.value}>
                    {c.label}
                  </option>
                ))}
              </select>
            </Hint>
          </div>
        ) : form.expiresAt ? (
          <div className="field">
            <span className="tile-note">
              Only an Allow can expire, so saving this rule removes its end
              date and it applies until you change or remove it.
            </span>
          </div>
        ) : null}
        {isNew ? (
          <div className="field">
            <label htmlFor="dc-stage">Stage</label>
            <Hint text={STAGE_HINT}>
              <select
                id="dc-stage"
                className="input"
                value={form.stage}
                onChange={(e) => set("stage", e.target.value as PolicyStage)}
              >
                {(["simulate", "notify", "enforce"] as const).map((s) => (
                  <option key={s} value={s}>
                    {STAGE_LABELS[s]}
                  </option>
                ))}
              </select>
            </Hint>
            {prefill ? (
              <p className="tile-note">
                {prefill.stageFrom
                  ? `The stage of "${prefill.stageFrom.name}", the device rule that decided the event.`
                  : "Simulate: no device rule decided the event."}
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
      {form.action !== "allow" ? (
        <div className="field">
          <label htmlFor="dc-message">What the person is told (optional)</label>
          <Input
            id="dc-message"
            value={form.message}
            maxLength={300}
            onChange={(e) => set("message", e.target.value)}
            placeholder="Leave empty for a message that names this rule and says what to do"
          />
          {show("message")}
        </div>
      ) : null}
      <p className="tile-note">
        Enforced on:{" "}
        {OSES.map((os) => (
          <Badge
            key={os}
            className="badge"
            data-tone={outcomeTone(on[os].outcome)}
            style={{ marginRight: 6 }}
          >
            {on[os].text}
          </Badge>
        ))}
      </p>
      <p className="tile-note" role="note">
        Takes effect after the next publish.
        {isNew ? stageNote(form.stage) : ""}
      </p>
      <div className="filters" style={{ marginBottom: 0 }}>
        <button
          className={buttonVariants({ variant: "default" })}
          disabled={busy}
        >
          {busy ? "Saving…" : isNew ? "Add rule" : "Save rule"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline" })}
          onClick={onCancel}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
