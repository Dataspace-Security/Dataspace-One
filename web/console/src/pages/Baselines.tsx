import { useMemo, useState } from "react";
import type { SessionInfo } from "../lib/api";
import {
  OS_LABEL,
  REMEDIATION_LABEL,
  STATUS_LABEL,
  baselinesApi,
  byDevice,
  failingDevices,
  rollbackable,
  type BaselineCheck,
  type Remediation,
} from "../lib/baselines";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { ConfirmButton, EmptyState, Loading, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * Configuration baselines (PRD 7.20): CIS-style checks every device of an
 * OS evaluates, per-device and per-rule compliance, drift over time, and
 * remediations an administrator approves for named devices.
 *
 * These are configuration findings, not patches (Rule 12): they are not on
 * the Patches page and do not count toward patch compliance.
 */
export function Baselines({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const canManage = session.role === "owner" || session.role === "admin";
  const opts = { onUnauthenticated };
  const catalog = useAsync(() => baselinesApi.catalog(), [], opts);
  const list = useAsync(() => baselinesApi.list(), [], opts);
  const compliance = useAsync(() => baselinesApi.compliance(), [], opts);
  const drift = useAsync(() => baselinesApi.drift(), [], opts);
  const remediations = useAsync(() => baselinesApi.remediations(), [], opts);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("");
  const [failingOnly, setFailingOnly] = useState(true);

  const checks = useMemo(() => {
    const m = new Map<string, BaselineCheck>();
    for (const c of catalog.data?.checks ?? []) m.set(c.id, c);
    return m;
  }, [catalog.data]);
  const title = (id: string) => checks.get(id)?.title ?? id;
  const results = compliance.data?.results ?? [];
  const devices = byDevice(results);
  const shownDevices = failingOnly
    ? devices.filter((d) => d.failing > 0)
    : devices;
  const rems = remediations.data?.remediations ?? [];
  const canRollBack = rollbackable(rems);
  const baselines = list.data?.baselines ?? [];

  const act = (p: Promise<unknown>, ok: string) => {
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    p.then(() => {
      setDone(ok);
      list.reload();
      compliance.reload();
      remediations.reload();
    })
      .catch((e) =>
        setError(e instanceof Error ? e.message : "Could not do that"),
      )
      .finally(() => setBusy(false));
  };
  const needReason = () => {
    if (reason.trim() === "") {
      setError(
        "Give a reason first: it is recorded with the approval in the audit log.",
      );
      return false;
    }
    return true;
  };

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title="Configuration baselines"
        description="Security settings each device checks against a baseline (in the spirit of the CIS Level 1 benchmarks). A failing setting is changed only when an administrator approves it for named devices; the device keeps what it found so the change can be rolled back. These are configuration findings, not patches."
      />
      {error ? <Notice>{error}</Notice> : null}
      {done ? <Notice tone="success">{done}</Notice> : null}

      <section aria-label="Summary" className="text-sm">
        {compliance.data ? (
          <p className="m-0">
            <strong>{compliance.data.compliant}</strong> of{" "}
            <strong>{compliance.data.devices}</strong> reporting devices pass
            every rule they check.
          </p>
        ) : compliance.loading ? (
          <Loading />
        ) : null}
      </section>

      <section aria-label="Baselines" className="flex flex-col gap-2">
        <h2 className="m-0 text-[15px] font-semibold">Baselines</h2>
        {list.data && baselines.length === 0 ? (
          <EmptyState>
            No baseline yet. Start from the built-in Level 1 set for an OS.
          </EmptyState>
        ) : null}
        {baselines.length > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Name</th>
                <th>OS</th>
                <th>Rules</th>
                <th>Applies to</th>
                <th>State</th>
                {canManage ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {baselines.map((b) => (
                <tr key={b.id} className="border-t">
                  <td>{b.name}</td>
                  <td>{OS_LABEL[b.os] ?? b.os}</td>
                  <td title={b.rules.map((r) => title(r.id)).join("\n")}>
                    {b.rules.length}
                  </td>
                  <td>
                    {b.group_name || `Every ${OS_LABEL[b.os] ?? b.os} device`}
                  </td>
                  <td>
                    {b.enabled ? "On" : "Off"}
                    {canManage ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="ml-2"
                        disabled={busy}
                        onClick={() =>
                          act(
                            baselinesApi.update(b.id, {
                              name: b.name,
                              enabled: !b.enabled,
                            }),
                            `${b.name} turned ${b.enabled ? "off" : "on"}.`,
                          )
                        }
                      >
                        Turn {b.enabled ? "off" : "on"}
                      </Button>
                    ) : null}
                  </td>
                  {canManage ? (
                    <td className="text-right">
                      <ConfirmButton
                        label="Delete"
                        danger
                        disabled={busy}
                        onConfirm={() =>
                          act(baselinesApi.remove(b.id), `${b.name} deleted.`)
                        }
                      />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
        {canManage ? (
          <div className="flex flex-wrap gap-2">
            {["windows", "linux", "macos"]
              .filter(
                (os) =>
                  !baselines.some((b) => b.os === os && b.builtin === "level1"),
              )
              .map((os) => (
                <Button
                  key={os}
                  type="button"
                  size="sm"
                  intent="approve"
                  disabled={busy}
                  onClick={() =>
                    act(
                      baselinesApi.create({
                        name: `${OS_LABEL[os]} Level 1`,
                        os,
                        builtin: "level1",
                      }),
                      `${OS_LABEL[os]} Level 1 added. Devices check it with their next ops document.`,
                    )
                  }
                >
                  Add {OS_LABEL[os]} Level 1
                </Button>
              ))}
          </div>
        ) : null}
      </section>

      <section aria-label="Rules" className="flex flex-col gap-2">
        <h2 className="m-0 text-[15px] font-semibold">By rule</h2>
        {canManage ? (
          <div className="field mb-0 max-w-xl">
            <label htmlFor="bl-reason">
              Reason for an approval (recorded in the audit log)
            </label>
            <Input
              id="bl-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>
        ) : null}
        {compliance.data && compliance.data.rules.length === 0 ? (
          <EmptyState>No device has reported a baseline result yet.</EmptyState>
        ) : null}
        {(compliance.data?.rules.length ?? 0) > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Rule</th>
                <th>OS</th>
                <th className="text-right">Pass</th>
                <th className="text-right">Fail</th>
                <th className="text-right">Could not check</th>
                {canManage ? (
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {compliance.data!.rules.map((r) => {
                const failing = failingDevices(results, r.rule_id);
                const c = checks.get(r.rule_id);
                return (
                  <tr
                    key={r.rule_id}
                    className="border-t"
                    data-failing={r.fail > 0 ? "true" : undefined}
                  >
                    <td title={c?.why}>
                      {r.title || r.rule_id}
                      {c && !c.remediable && c.no_remediation ? (
                        <div className="text-xs text-muted-foreground">
                          {c.no_remediation}
                        </div>
                      ) : null}
                    </td>
                    <td>{OS_LABEL[r.os] ?? r.os}</td>
                    <td className="text-right">{r.pass}</td>
                    <td className="text-right">{r.fail}</td>
                    <td className="text-right">{r.error}</td>
                    {canManage ? (
                      <td>
                        {r.remediable && failing.length > 0 ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busy}
                            aria-label={`Approve fixing ${r.title} on ${failing.length} device(s)`}
                            onClick={() =>
                              needReason() &&
                              act(
                                baselinesApi.approve({
                                  rule_id: r.rule_id,
                                  action: "remediate",
                                  device_ids: failing,
                                  reason,
                                }),
                                `Approved for ${failing.length} device(s). Each changes the setting with its next ops document and reports back.`,
                              )
                            }
                          >
                            Approve fix on {failing.length}
                          </Button>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : null}
      </section>

      <section aria-label="Devices" className="flex flex-col gap-2">
        <div className="flex items-center gap-3">
          <h2 className="m-0 text-[15px] font-semibold">By device</h2>
          <label className="flex items-center gap-1.5 text-sm">
            <input
              type="checkbox"
              checked={failingOnly}
              onChange={(e) => setFailingOnly(e.target.checked)}
            />
            Failing devices only
          </label>
        </div>
        {compliance.data && shownDevices.length === 0 ? (
          <p className="m-0 text-sm text-muted-foreground">
            {failingOnly
              ? "No device fails a rule."
              : "No device has reported yet."}
          </p>
        ) : null}
        {shownDevices.map((d) => (
          <details
            key={d.device_id}
            className="rounded-md border px-3 py-2"
            open={shownDevices.length <= 5}
          >
            <summary className="cursor-pointer text-sm">
              <strong>{d.hostname || d.device_id}</strong> ·{" "}
              {OS_LABEL[d.os] ?? d.os} ·{" "}
              {d.failing > 0 ? `${d.failing} failing` : "all pass"}
            </summary>
            <table className="mt-2 w-full text-sm">
              <tbody>
                {d.results.map((r) => (
                  <tr key={r.rule_id} className="border-t">
                    <td>{title(r.rule_id)}</td>
                    <td>{STATUS_LABEL[r.status] ?? r.status}</td>
                    <td className="text-xs text-muted-foreground">
                      {r.observed}
                    </td>
                    <td
                      className="text-xs text-muted-foreground"
                      title={absoluteTime(r.status_since)}
                    >
                      since {relativeTime(r.status_since)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        ))}
      </section>

      <section aria-label="Drift" className="flex flex-col gap-2">
        <h2 className="m-0 text-[15px] font-semibold">Drift</h2>
        {drift.data && drift.data.drift.length === 0 ? (
          <p className="m-0 text-sm text-muted-foreground">
            No rule has changed result on any device yet.
          </p>
        ) : null}
        {(drift.data?.drift.length ?? 0) > 0 ? (
          <ul className="m-0 list-none p-0 text-sm">
            {drift.data!.drift.slice(0, 50).map((x, i) => (
              <li key={i} className="border-t py-1">
                <span title={absoluteTime(x.at)}>{relativeTime(x.at)}</span> ·{" "}
                {x.hostname} · {title(x.rule_id)}:{" "}
                {STATUS_LABEL[x.from_status] ?? x.from_status} →{" "}
                <strong>{STATUS_LABEL[x.to_status] ?? x.to_status}</strong>
                {x.observed ? (
                  <span className="text-muted-foreground"> ({x.observed})</span>
                ) : null}
              </li>
            ))}
          </ul>
        ) : null}
      </section>

      <section aria-label="Remediations" className="flex flex-col gap-2">
        <h2 className="m-0 text-[15px] font-semibold">Approved changes</h2>
        {remediations.data && rems.length === 0 ? (
          <p className="m-0 text-sm text-muted-foreground">
            No change has been approved.
          </p>
        ) : null}
        {rems.length > 0 ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Device</th>
                <th>Rule</th>
                <th>Change</th>
                <th>State</th>
                <th>Approved by</th>
                {canManage ? (
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rems.map((r: Remediation) => (
                <tr key={r.id} className="border-t">
                  <td>{r.hostname}</td>
                  <td>{title(r.rule_id)}</td>
                  <td>{r.action === "rollback" ? "Roll back" : "Fix"}</td>
                  <td title={r.detail}>
                    {REMEDIATION_LABEL[r.state]}
                    {r.detail ? (
                      <div className="text-xs text-muted-foreground">
                        {r.detail}
                      </div>
                    ) : null}
                    {r.previous ? (
                      <div className="text-xs text-muted-foreground">
                        Was: {r.previous}
                      </div>
                    ) : null}
                  </td>
                  <td>
                    {r.approved_by}
                    <div className="text-xs text-muted-foreground">
                      {r.reason}
                    </div>
                  </td>
                  {canManage ? (
                    <td>
                      {canRollBack.some((x) => x.id === r.id) &&
                      checks.get(r.rule_id)?.roll_back ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          onClick={() =>
                            needReason() &&
                            act(
                              baselinesApi.approve({
                                rule_id: r.rule_id,
                                action: "rollback",
                                device_ids: [r.device_id],
                                reason,
                              }),
                              `Roll back approved for ${r.hostname}.`,
                            )
                          }
                        >
                          Roll back
                        </Button>
                      ) : null}
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </section>
    </div>
  );
}
