import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Notice } from "./ui";
import {
  ldapTransportProblem,
  platformApi,
  type LdapConfig,
  type LdapConfigInput,
  type LoginAttribute,
  type MappableRole,
} from "../lib/platformGaps";

const ATTRS: { id: LoginAttribute; label: string }[] = [
  { id: "upn", label: "User principal name (asha@corp.example)" },
  { id: "sam", label: "sAMAccountName (CORP\\asha or asha)" },
  { id: "mail", label: "Email address" },
];
const ROLES: MappableRole[] = ["admin", "analyst", "auditor"];

/** "Group = role" lines, the way people write a mapping by hand. */
export function parseGroupRoles(text: string): {
  roles: Record<string, MappableRole>;
  problem?: string;
} {
  const roles: Record<string, MappableRole> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const at = line.lastIndexOf("=");
    if (at <= 0) return { roles, problem: `"${line}" is not "group = role"` };
    const group = line.slice(0, at).trim();
    const role = line
      .slice(at + 1)
      .trim()
      .toLowerCase() as MappableRole;
    if (!ROLES.includes(role))
      return {
        roles,
        problem: `${group}: a group maps to admin, analyst or auditor`,
      };
    roles[group] = role;
  }
  return { roles };
}

function rolesText(r: Record<string, string>): string {
  return Object.entries(r)
    .map(([g, role]) => `${g} = ${role}`)
    .join("\n");
}

/**
 * Settings › Sign-in › Directory (LDAP / Active Directory).
 *
 * People sign in with their directory username and password; the server
 * binds as a service account, finds them, and asks the directory to check
 * the password. The workspace's second-factor rule applies on top, and the
 * console account's lockout counts wrong passwords. Only the owner changes
 * it, as with every other sign-in method; an administrator reads it.
 */
export function LdapCard({ canEdit }: { canEdit: boolean }) {
  const [cfg, setCfg] = useState<LdapConfig>();
  const [form, setForm] = useState<LdapConfigInput>();
  const [groups, setGroups] = useState("");
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  const [busy, setBusy] = useState(false);

  const show = (c: LdapConfig) => {
    setCfg(c);
    setForm({
      enabled: c.enabled,
      url: c.url,
      start_tls: c.start_tls,
      ca_pem: c.ca_pem,
      bind_dn: c.bind_dn,
      bind_password: "",
      base_dn: c.base_dn,
      login_attributes: c.login_attributes,
      group_roles: c.group_roles,
      default_role: c.default_role,
      provision_users: c.provision_users,
      department_attribute: c.department_attribute,
    });
    setGroups(rolesText(c.group_roles ?? {}));
  };

  useEffect(() => {
    platformApi
      .ldapConfig()
      .then(show)
      .catch((e) =>
        setMessage({
          tone: "error",
          text: e instanceof Error ? e.message : "Could not load",
        }),
      );
  }, []);

  if (!form || !cfg) {
    return message ? <Notice>{message.text}</Notice> : null;
  }
  const transport = ldapTransportProblem(form.url, form.start_tls);
  const parsed = parseGroupRoles(groups);
  const set = (patch: Partial<LdapConfigInput>) =>
    setForm({ ...form, ...patch });
  const input = (): LdapConfigInput => ({ ...form, group_roles: parsed.roles });

  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setMessage(undefined);
    try {
      setMessage({ tone: "success", text: await fn() });
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "That did not work",
      });
    } finally {
      setBusy(false);
    }
  };

  const disabled = !canEdit || busy;
  return (
    <section
      aria-labelledby="ldap-title"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <h2 id="ldap-title" className="text-[15px] font-semibold tracking-tight">
        Directory sign-in (LDAP / Active Directory)
      </h2>
      <p className="mb-3 text-[13px] text-foreground-secondary">
        People sign in with their directory username and password. The directory
        checks the password; this console never stores it. Your second-factor
        rule still applies, and repeated wrong passwords lock the console
        account.
      </p>
      {cfg.last_error ? (
        <Notice tone="warning">Last directory problem: {cfg.last_error}</Notice>
      ) : null}
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      <div className="grid gap-3 lg:grid-cols-2">
        <label className="flex items-center gap-2 text-[13px] lg:col-span-2">
          <input
            type="checkbox"
            checked={form.enabled}
            disabled={disabled}
            onChange={(e) => set({ enabled: e.target.checked })}
          />
          Offer directory sign-in on the sign-in page
        </label>
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Directory address
          <Input
            aria-label="Directory address"
            value={form.url}
            disabled={disabled}
            placeholder="ldaps://dc1.corp.example:636"
            onChange={(e) => set({ url: e.target.value })}
          />
        </label>
        <label className="flex items-center gap-2 self-end text-[13px]">
          <input
            type="checkbox"
            checked={form.start_tls}
            disabled={disabled}
            onChange={(e) => set({ start_tls: e.target.checked })}
          />
          Use StartTLS (for an ldap:// address)
        </label>
        {transport ? (
          <p
            role="alert"
            className="text-[13px] text-tone-danger-fg lg:col-span-2"
          >
            {transport}
          </p>
        ) : null}
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Service account DN
          <Input
            aria-label="Service account DN"
            value={form.bind_dn}
            disabled={disabled}
            placeholder="CN=svc-dss,OU=Service,DC=corp,DC=example"
            onChange={(e) => set({ bind_dn: e.target.value })}
          />
        </label>
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Service account password
          <Input
            aria-label="Service account password"
            type="password"
            autoComplete="new-password"
            value={form.bind_password}
            disabled={disabled}
            placeholder={
              cfg.has_password ? "Saved; leave empty to keep it" : ""
            }
            onChange={(e) => set({ bind_password: e.target.value })}
          />
        </label>
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Search base DN
          <Input
            aria-label="Search base DN"
            value={form.base_dn}
            disabled={disabled}
            placeholder="DC=corp,DC=example"
            onChange={(e) => set({ base_dn: e.target.value })}
          />
        </label>
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Department attribute
          <Input
            aria-label="Department attribute"
            value={form.department_attribute}
            disabled={disabled}
            onChange={(e) => set({ department_attribute: e.target.value })}
          />
        </label>
        <fieldset className="text-[13px] lg:col-span-2">
          <legend className="font-medium">People may type their</legend>
          {ATTRS.map((a) => (
            <label key={a.id} className="mr-4 inline-flex items-center gap-1">
              <input
                type="checkbox"
                checked={form.login_attributes.includes(a.id)}
                disabled={disabled}
                onChange={(e) =>
                  set({
                    login_attributes: e.target.checked
                      ? [...form.login_attributes, a.id]
                      : form.login_attributes.filter((x) => x !== a.id),
                  })
                }
              />
              {a.label}
            </label>
          ))}
        </fieldset>
        <label className="flex flex-col gap-1 text-[13px] font-medium lg:col-span-2">
          Group to role, one per line
          <Textarea
            aria-label="Group to role"
            value={groups}
            disabled={disabled}
            placeholder={"DLP Analysts = analyst\nSecurity Leads = admin"}
            onChange={(e) => setGroups(e.target.value)}
          />
        </label>
        {parsed.problem ? (
          <p
            role="alert"
            className="text-[13px] text-tone-danger-fg lg:col-span-2"
          >
            {parsed.problem}
          </p>
        ) : null}
        <label className="flex flex-col gap-1 text-[13px] font-medium">
          Role when no group matches
          <Select
            value={form.default_role}
            disabled={disabled}
            onValueChange={(v) => set({ default_role: v as MappableRole })}
          >
            <SelectTrigger aria-label="Default role" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ROLES.map((r) => (
                <SelectItem key={r} value={r}>
                  {r}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        <label className="flex items-center gap-2 self-end text-[13px]">
          <input
            type="checkbox"
            checked={form.provision_users}
            disabled={disabled}
            onChange={(e) => set({ provision_users: e.target.checked })}
          />
          Create a console account at first sign-in
        </label>
      </div>
      {canEdit ? (
        <div className="mt-4 flex flex-wrap gap-2">
          <Button
            disabled={busy || !!transport || !!parsed.problem}
            onClick={() =>
              void run(async () => {
                show(await platformApi.saveLdapConfig(input()));
                return "Saved.";
              })
            }
          >
            Save
          </Button>
          <Button
            variant="outline"
            disabled={busy || !!transport}
            onClick={() =>
              void run(async () => {
                const r = await platformApi.testLdap(input());
                if (!r.ok)
                  throw new Error(
                    r.error ?? "The directory refused the connection.",
                  );
                return "The directory accepted the service account.";
              })
            }
          >
            Test connection
          </Button>
          {cfg.configured ? (
            <Button
              variant="ghost"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await platformApi.removeLdapConfig();
                  show(await platformApi.ldapConfig());
                  return "Removed. Nobody can sign in with a directory password now.";
                })
              }
            >
              Remove
            </Button>
          ) : null}
        </div>
      ) : (
        <p className="mt-3 text-[13px] text-foreground-secondary">
          Only the workspace owner can change directory sign-in.
        </p>
      )}
    </section>
  );
}
