import { useState } from "react";
import {
  api,
  ApiError,
  type PartnerCustomer,
  type PartnerRole,
  type PartnerStaff,
  type SessionInfo,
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
import { PartnerTemplates } from "./PartnerTemplates";
import {
  PartnerBrandingSection,
  PartnerUsageSection,
} from "./PartnerBrandingUsage";

const ROLE_LABEL: Record<PartnerRole, string> = {
  partner_admin: "Partner admin",
  partner_analyst: "Partner analyst",
  partner_readonly: "Partner read-only",
};

/**
 * PRD 45, the partner's side: the customers this person reaches, each with
 * its own numbers (computed inside that customer, never combined), and the
 * way into one. Partner admins also provision customers and redeem link
 * codes; the workspace's admins decide who is partner staff.
 */
export function PartnerConsole({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isWorkspaceAdmin = session.role === "owner" || session.role === "admin";
  const self = useAsync(() => api.partnerSelf(), [], { onUnauthenticated });
  const isStaff = !!self.data?.role;
  const customers = useAsync(
    () =>
      isStaff
        ? api.partnerCustomers()
        : Promise.resolve({ customers: [] as PartnerCustomer[] }),
    [isStaff],
    { onUnauthenticated },
  );
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");

  const run = async (fn: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await fn();
      if (done) setNote(done);
      customers.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  };

  const open = async (c: PartnerCustomer) => {
    setBusy(true);
    setError(undefined);
    try {
      await api.enterCustomer(c.id);
      // The session is now the customer's: load its console from the top.
      window.location.assign("/");
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Could not open that customer.",
      );
      setBusy(false);
    }
  };

  if (self.data && !self.data.partner) {
    return (
      <div className="space-y-4">
        <PageHeader title="Partner customers" />
        <p className="text-sm text-muted-foreground">
          This workspace is not a partner. A managed service provider's
          workspace is made a partner by Dataspace; its people can then work in
          the customers that give them access.
        </p>
      </div>
    );
  }

  const partnerAdmin = self.data?.role === "partner_admin";
  const rows = customers.data?.customers ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Partner customers"
        description={
          self.data?.role
            ? `You are ${ROLE_LABEL[self.data.role as PartnerRole].toLowerCase()} here.`
            : "You have no partner role in this workspace yet."
        }
      />
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}

      {isStaff && (
        <section className="space-y-2">
          <h2 className="text-base font-semibold">Customers</h2>
          {customers.data && rows.length === 0 && (
            <p className="text-sm text-muted-foreground">No customers yet.</p>
          )}
          {rows.length > 0 && (
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th>Customer</th>
                  <th className="text-right">Devices</th>
                  <th className="text-right">Reporting</th>
                  <th className="text-right">Open incidents</th>
                  <th className="text-right">Overdue</th>
                  <th className="text-right">Patch compliance</th>
                  <th>You act as</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id} className="border-t">
                    <td>
                      {c.name}
                      {c.organization && c.organization !== c.name && (
                        <div className="text-xs text-muted-foreground">
                          {c.organization}
                        </div>
                      )}
                    </td>
                    {c.unavailable ? (
                      <td colSpan={5} className="text-muted-foreground">
                        Numbers unavailable right now
                      </td>
                    ) : (
                      <>
                        <td className="text-right">{c.devices}</td>
                        <td className="text-right">{c.reporting}</td>
                        <td className="text-right">{c.open_incidents}</td>
                        <td className="text-right">{c.overdue_incidents}</td>
                        <td className="text-right">
                          {c.patch_compliance_percent == null
                            ? "–"
                            : `${c.patch_compliance_percent}%`}
                        </td>
                      </>
                    )}
                    <td>{c.acts_as}</td>
                    <td className="text-right">
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => void open(c)}
                      >
                        Open
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="text-xs text-muted-foreground">
            Opening a customer needs a sign-in with a second factor. You leave
            this workspace and everything you do there is in the customer's
            audit log.
          </p>
        </section>
      )}

      {partnerAdmin && (
        <section className="grid gap-6 md:grid-cols-2">
          <div className="space-y-2">
            <h2 className="text-base font-semibold">
              Add a customer with a code
            </h2>
            <p className="text-sm text-muted-foreground">
              The customer creates it under Settings → Partner access.
            </p>
            <input
              aria-label="Link code"
              className="w-full rounded border px-2 py-1 font-mono text-sm"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="dsone_plink_…"
            />
            <Button
              disabled={busy || !code.trim()}
              onClick={() =>
                void run(async () => {
                  const link = await api.redeemPartnerCode(code.trim());
                  setCode("");
                  setNote(`${link.customer_name} added.`);
                })
              }
            >
              Add customer
            </Button>
          </div>
          <div className="space-y-2">
            <h2 className="text-base font-semibold">
              Create a customer workspace
            </h2>
            <input
              aria-label="Customer name"
              className="w-full rounded border px-2 py-1 text-sm"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Customer name"
            />
            <input
              aria-label="Customer address"
              className="w-full rounded border px-2 py-1 text-sm"
              value={slug}
              onChange={(e) => setSlug(e.target.value.toLowerCase())}
              placeholder="workspace address, e.g. acme-bank"
            />
            <Button
              disabled={busy || !slug.trim() || !name.trim()}
              onClick={() =>
                void run(async () => {
                  await api.provisionCustomer({
                    slug: slug.trim(),
                    name: name.trim(),
                  });
                  setSlug("");
                  setName("");
                }, "Customer workspace created. Open it to invite the customer's own administrators.")
              }
            >
              Create
            </Button>
          </div>
        </section>
      )}

      {isStaff && (
        <PartnerTemplates
          canEdit={partnerAdmin}
          onUnauthenticated={onUnauthenticated}
        />
      )}

      {partnerAdmin && (
        <PartnerUsageSection onUnauthenticated={onUnauthenticated} />
      )}
      {partnerAdmin && (
        <PartnerBrandingSection onUnauthenticated={onUnauthenticated} />
      )}

      {isWorkspaceAdmin && self.data?.partner && (
        <StaffSection customers={rows} onUnauthenticated={onUnauthenticated} />
      )}
    </div>
  );
}

function StaffSection({
  customers,
  onUnauthenticated,
}: {
  customers: PartnerCustomer[];
  onUnauthenticated: () => void;
}) {
  const staff = useAsync(() => api.partnerStaff(), [], { onUnauthenticated });
  const people = useAsync(() => api.users(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [editing, setEditing] = useState<{
    user_id: string;
    email: string;
    role: PartnerRole;
    all: boolean;
    picked: string[];
  }>();

  const byID = new Map(
    (staff.data?.staff ?? []).map((s: PartnerStaff) => [s.user_id, s]),
  );
  const save = async () => {
    if (!editing) return;
    setError(undefined);
    try {
      await api.setPartnerStaff(editing.user_id, {
        role: editing.role,
        all_customers: editing.all,
        customers: editing.all ? [] : editing.picked,
      });
      setEditing(undefined);
      staff.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not save.");
    }
  };

  return (
    <section className="space-y-2">
      <h2 className="text-base font-semibold">Partner staff</h2>
      <p className="text-sm text-muted-foreground">
        Who in this workspace works in customers, with which role, and in which
        customers. A change signs the person out of customers at once.
      </p>
      {error && <Notice>{error}</Notice>}
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left">
            <th>Person</th>
            <th>Partner role</th>
            <th>Customers</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {(people.data ?? [])
            .filter((u) => !u.disabled)
            .map((u) => {
              const s = byID.get(u.id);
              return (
                <tr key={u.id} className="border-t">
                  <td>{u.email}</td>
                  <td>{s ? ROLE_LABEL[s.role] : "–"}</td>
                  <td>
                    {!s
                      ? ""
                      : s.all_customers
                        ? "All"
                        : `${s.customers.length} selected`}
                  </td>
                  <td className="space-x-2 text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        setEditing({
                          user_id: u.id,
                          email: u.email,
                          role: s?.role ?? "partner_analyst",
                          all: s?.all_customers ?? false,
                          picked: s?.customers ?? [],
                        })
                      }
                    >
                      {s ? "Change" : "Make staff"}
                    </Button>
                    {s && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void api
                            .removePartnerStaff(u.id)
                            .then(() => staff.reload())
                        }
                      >
                        Remove
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
        </tbody>
      </table>

      {editing && (
        <div
          className="space-y-2 rounded border p-3 text-sm"
          aria-label="Edit partner staff"
        >
          <div className="font-medium">{editing.email}</div>
          <label className="flex items-center gap-2">
            Role
            <Select
              value={editing.role}
              onValueChange={(v) =>
                setEditing({ ...editing, role: v as PartnerRole })
              }
            >
              <SelectTrigger size="sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(ROLE_LABEL) as PartnerRole[]).map((r) => (
                  <SelectItem key={r} value={r}>
                    {ROLE_LABEL[r]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={editing.all}
              onChange={(e) =>
                setEditing({ ...editing, all: e.target.checked })
              }
            />
            Every customer, including ones added later
          </label>
          {!editing.all && (
            <fieldset className="space-y-1">
              {customers.map((c) => (
                <label key={c.id} className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={editing.picked.includes(c.id)}
                    onChange={(e) =>
                      setEditing({
                        ...editing,
                        picked: e.target.checked
                          ? [...editing.picked, c.id]
                          : editing.picked.filter((id) => id !== c.id),
                      })
                    }
                  />
                  {c.name}
                </label>
              ))}
            </fieldset>
          )}
          <div className="space-x-2">
            <Button size="sm" onClick={() => void save()}>
              Save
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setEditing(undefined)}
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
