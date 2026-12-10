import { useState } from "react";
import {
  api,
  ApiError,
  thisMonth,
  type PartnerLink,
  type PartnerMaxRole,
  type PartnerUsageMonth,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { OfferedTemplates } from "./OfferedTemplates";

const ROLE_LABEL: Record<PartnerMaxRole, string> = {
  admin: "Admin (change settings and policies)",
  analyst: "Analyst (work incidents, no configuration)",
  auditor: "Read only",
};

/**
 * PRD 45, the customer's side: which managed service providers can work in
 * this workspace, the most each may do, and revoking one -- effective on the
 * partner's next request. Only this workspace's own owners and admins see it;
 * a partner never manages its own access.
 */
export function PartnerAccess({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.partnerAccess(), [], { onUnauthenticated });
  const [maxRole, setMaxRole] = useState<PartnerMaxRole>("analyst");
  const [hours, setHours] = useState(72);
  const [code, setCode] = useState<
    { code: string; expires_at: string } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [usage, setUsage] = useState<{
    partner: string;
    rows: PartnerUsageMonth[];
  }>();

  const showUsage = (p: PartnerLink) =>
    void api
      .customerUsage(p.partner_id, thisMonth())
      .then((r) => setUsage({ partner: p.partner_name, rows: r.usage }))
      .catch((err) =>
        setError(
          err instanceof ApiError ? err.message : "Could not read usage.",
        ),
      );

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
      list.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  };

  const issue = () =>
    run(async () => {
      const out = await api.createPartnerCode(maxRole, hours);
      setCode({ code: out.code, expires_at: out.expires_at });
    });

  const revoke = (p: PartnerLink) => {
    if (
      !window.confirm(
        `Revoke ${p.partner_name}? Their people are signed out of this workspace at once and cannot return without a new code.`,
      )
    )
      return;
    void run(() => api.revokePartner(p.partner_id));
  };

  const partners = list.data?.partners ?? [];
  const active = partners.filter((p) => !p.revoked_at);
  const revoked = partners.filter((p) => p.revoked_at);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Partner access"
        description="Managed service providers that can work in this workspace. Everything they do is in your audit log."
      />
      {error && <Notice>{error}</Notice>}
      {list.error && <Notice>{list.error}</Notice>}

      <section className="space-y-2">
        <h2 className="text-base font-semibold">Partners with access</h2>
        {list.data && active.length === 0 && (
          <p className="text-sm text-muted-foreground">
            No partner can work in this workspace.
          </p>
        )}
        {active.length > 0 && (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Partner</th>
                <th>Most they may do</th>
                <th>Since</th>
                <th>Linked by</th>
                {canEdit && <th />}
              </tr>
            </thead>
            <tbody>
              {active.map((p) => (
                <tr key={p.partner_id} className="border-t">
                  <td>{p.partner_name}</td>
                  <td>
                    {canEdit ? (
                      <Select
                        value={p.max_role}
                        disabled={busy}
                        onValueChange={(v) =>
                          void run(() =>
                            api.setPartnerMaxRole(
                              p.partner_id,
                              v as PartnerMaxRole,
                            ),
                          )
                        }
                      >
                        <SelectTrigger
                          size="sm"
                          aria-label={`Most ${p.partner_name} may do`}
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {(Object.keys(ROLE_LABEL) as PartnerMaxRole[]).map(
                            (r) => (
                              <SelectItem key={r} value={r}>
                                {ROLE_LABEL[r]}
                              </SelectItem>
                            ),
                          )}
                        </SelectContent>
                      </Select>
                    ) : (
                      ROLE_LABEL[p.max_role]
                    )}
                  </td>
                  <td>{new Date(p.linked_at).toLocaleDateString()}</td>
                  <td>{p.linked_by}</td>
                  {canEdit && (
                    <td className="space-x-2 text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => showUsage(p)}
                      >
                        What they meter
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        onClick={() => revoke(p)}
                      >
                        Revoke
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {usage && (
          <p className="text-sm" role="status">
            {usage.rows[0]
              ? `${usage.partner}, this month: ${usage.rows[0].days_metered} days metered, peak ${usage.rows[0].peak_devices} devices, ${usage.rows[0].device_days} device-days.`
              : `${usage.partner} has metered nothing for this workspace this month.`}
          </p>
        )}
        <p className="text-xs text-muted-foreground">
          Whatever you allow, a partner cannot invite people, create API keys,
          change sign-in or roles, or change partner access: nothing they could
          leave behind after you revoke them.
        </p>
      </section>

      {canEdit && (
        <section className="space-y-2">
          <h2 className="text-base font-semibold">Give a partner access</h2>
          <p className="text-sm text-muted-foreground">
            Create a one-time code and send it to your provider. It works once,
            and only until it expires.
          </p>
          <div className="flex flex-wrap items-end gap-3 text-sm">
            <label className="flex flex-col gap-1">
              Most they may do
              <Select
                value={maxRole}
                onValueChange={(v) => setMaxRole(v as PartnerMaxRole)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(ROLE_LABEL) as PartnerMaxRole[]).map((r) => (
                    <SelectItem key={r} value={r}>
                      {ROLE_LABEL[r]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
            <label className="flex flex-col gap-1">
              Valid for
              <Select
                value={String(hours)}
                onValueChange={(v) => setHours(Number(v))}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="24">1 day</SelectItem>
                  <SelectItem value="72">3 days</SelectItem>
                  <SelectItem value="168">7 days</SelectItem>
                </SelectContent>
              </Select>
            </label>
            <Button disabled={busy} onClick={() => void issue()}>
              Create code
            </Button>
          </div>
          {code && (
            <Notice tone="success">
              <span className="font-mono break-all">{code.code}</span>
              <br />
              Shown once. Expires {new Date(code.expires_at).toLocaleString()}.
            </Notice>
          )}
        </section>
      )}

      <OfferedTemplates
        canEdit={canEdit}
        onUnauthenticated={onUnauthenticated}
      />

      {revoked.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-base font-semibold">Revoked</h2>
          <ul className="text-sm text-muted-foreground">
            {revoked.map((p) => (
              <li key={p.partner_id}>
                {p.partner_name}: revoked{" "}
                {new Date(p.revoked_at!).toLocaleDateString()}
                {p.revoked_by ? ` by ${p.revoked_by}` : ""}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
