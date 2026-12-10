import { useEffect, useState } from "react";
import { Plus, ShieldCheck, Trash2 } from "lucide-react";
import {
  domainList,
  groupRoleRows,
  groupRolesFromRows,
  identityApi,
  type GroupRoleRow,
  type SamlConfig,
} from "../lib/identity";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { heldPartMessage } from "../lib/api-p8";
import { ConfirmButton, Loading, Notice, Segmented, Switch } from "./ui";
import { CopyButton } from "./TwoStep";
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
import { Card } from "@/components/ui/card";
import { buttonVariants } from "@/components/ui/button";

/** The built-in roles a new or mapped account may be given; as SSOCard. */
const ROLES = [
  { value: "analyst", label: "Analyst" },
  { value: "auditor", label: "Auditor" },
  { value: "admin", label: "Admin" },
  { value: "employee", label: "Employee (My activity only)" },
] as const;

type Source = "url" | "xml";

/**
 * SAML single sign-on, beside the OIDC card: for an identity provider that
 * speaks SAML 2.0 only (ADFS, older Okta and Ping set-ups). The admin hands
 * the IdP this deployment's service-provider values, then gives back the
 * IdP's metadata, by URL or as the XML file. Assertions must be signed;
 * unsigned ones are refused.
 */
export function SamlCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const config = useAsync(() => identityApi.samlConfig(), [], {
    onUnauthenticated,
  });
  if (config.loading && !config.data) {
    return (
      <Card className="card" style={{ marginTop: 20 }}>
        <Loading />
      </Card>
    );
  }
  if (config.error && !config.data) {
    return (
      <Card className="card" style={{ marginTop: 20 }}>
        <h2 className="card-title">SAML single sign-on</h2>
        <Notice>{config.error}</Notice>
      </Card>
    );
  }
  return <SamlForm data={config.data} onSaved={config.reload} />;
}

function SamlForm({
  data,
  onSaved,
}: {
  data: SamlConfig | undefined;
  onSaved: () => void;
}) {
  const [source, setSource] = useState<Source>("url");
  const [metadataURL, setMetadataURL] = useState("");
  const [metadataXML, setMetadataXML] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [emailAttr, setEmailAttr] = useState("");
  const [groupsAttr, setGroupsAttr] = useState("");
  const [rows, setRows] = useState<GroupRoleRow[]>([]);
  const [domains, setDomains] = useState("");
  const [provision, setProvision] = useState(false);
  const [role, setRole] = useState("analyst");
  const [saving, setSaving] = useState(false);
  // The owner recovery code each save mints, as the OIDC card shows it:
  // once, here, never readable again.
  const [recoveryCode, setRecoveryCode] = useState<string | undefined>();
  const [note, setNote] = useState<
    { text: string; tone: "success" | "warning" | "error" } | undefined
  >();

  // The form follows what the server has whenever it answers, as SSOCard.
  useEffect(() => {
    if (!data) return;
    setMetadataURL(data.metadata_url ?? "");
    setSource(data.configured && !data.metadata_url ? "xml" : "url");
    setMetadataXML("");
    setEnabled(data.configured ? data.enabled : true);
    setEmailAttr(data.email_attribute ?? "");
    setGroupsAttr(data.groups_attribute ?? "");
    setRows(groupRoleRows(data.group_roles));
    setDomains((data.allowed_domains ?? []).join(", "));
    setProvision(data.provision_users);
    setRole(data.default_role || "analyst");
  }, [data]);

  const readFile = async (file: File | undefined) => {
    if (!file) return;
    setMetadataXML(await file.text());
  };

  const save = async () => {
    setNote(undefined);
    const url = metadataURL.trim();
    const xml = metadataXML.trim();
    if (source === "url" && url && !url.startsWith("https://")) {
      setNote({ text: "The metadata URL must be https://.", tone: "warning" });
      return;
    }
    const metadata =
      source === "url"
        ? url
          ? { metadata_url: url }
          : {}
        : xml
          ? { metadata_xml: xml }
          : {};
    if (!data?.configured && Object.keys(metadata).length === 0) {
      setNote({
        text:
          source === "url"
            ? "Enter your identity provider's metadata URL."
            : "Paste or upload your identity provider's metadata XML.",
        tone: "warning",
      });
      return;
    }
    setSaving(true);
    try {
      const saved = await identityApi.putSamlConfig({
        ...metadata,
        enabled,
        email_attribute: emailAttr.trim(),
        groups_attribute: groupsAttr.trim(),
        group_roles: groupRolesFromRows(rows),
        allowed_domains: domainList(domains),
        provision_users: provision,
        default_role: role,
      });
      setRecoveryCode(saved.recovery_code);
      // M1: Owner or Admin mappings wait for a second person; the rest of
      // the save applied.
      const held = heldPartMessage(saved);
      setNote(
        held
          ? { text: held, tone: "warning" }
          : { text: "Saved.", tone: "success" },
      );
      onSaved();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not save",
        tone: "error",
      });
    } finally {
      setSaving(false);
    }
  };

  const remove = async () => {
    setNote(undefined);
    try {
      await identityApi.deleteSamlConfig();
      setNote({ text: "SAML sign-in was removed.", tone: "success" });
      onSaved();
    } catch (err) {
      setNote({
        text: err instanceof Error ? err.message : "Could not remove",
        tone: "error",
      });
    }
  };

  const setRow = (i: number, change: Partial<GroupRoleRow>) =>
    setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...change } : r)));

  const sp = data
    ? [
        { label: "Entity ID (audience)", value: data.sp_entity_id },
        { label: "ACS URL (reply URL)", value: data.sp_acs_url },
        { label: "Metadata URL", value: data.sp_metadata_url },
      ]
    : [];

  return (
    <Card className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">
        <ShieldCheck size={16} strokeWidth={2} />
        SAML single sign-on
      </h2>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: -6, marginBottom: 16 }}
      >
        For an identity provider that speaks SAML 2.0. Give it the values below,
        then give this page its metadata. Assertions must be signed: an unsigned
        response is refused.
      </p>

      {recoveryCode ? (
        <div className="notice notice-warning account-recovery-code">
          <strong>Owner recovery code — shown once.</strong> If SAML sign-in
          ever stops working, or the IP allow-list shuts the office out, an
          owner can use it at &ldquo;Can&rsquo;t sign in with SSO?&rdquo; on the
          sign-in page for a 60-minute break-glass session. Store it with your
          other break-glass secrets; saving this form again replaces it. Your
          previous recovery code no longer works.
          <code className="secret">{recoveryCode}</code>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={() => setRecoveryCode(undefined)}
          >
            I have stored it
          </Button>
        </div>
      ) : null}

      {data?.configured ? (
        <Notice tone="info">
          SAML is configured{data.enabled ? "" : " but switched off"}
          {data.idp_entity_id ? ` for ${data.idp_entity_id}` : ""}.
          {data.idp_cert_expires_at ? (
            <>
              {" "}
              The signing certificate expires{" "}
              <span title={absoluteTime(data.idp_cert_expires_at)}>
                {relativeTime(data.idp_cert_expires_at)}
              </span>
              .
            </>
          ) : null}
        </Notice>
      ) : null}

      <h3 className="identity-subhead">For your identity provider</h3>
      <dl className="identity-sp">
        {sp.map((v) => (
          <div key={v.label}>
            <dt>{v.label}</dt>
            <dd>
              <code className="secret">{v.value}</code>
              <CopyButton text={v.value} label={v.label} />
            </dd>
          </div>
        ))}
      </dl>

      <h3 className="identity-subhead">From your identity provider</h3>
      <Segmented<Source>
        label="Metadata source"
        value={source}
        onChange={setSource}
        options={[
          { value: "url", label: "Metadata URL" },
          { value: "xml", label: "Metadata XML" },
        ]}
      />
      {source === "url" ? (
        <div className="field" style={{ marginTop: 12 }}>
          <label htmlFor="saml-metadata-url">Metadata URL</label>
          <Input
            id="saml-metadata-url"
            value={metadataURL}
            onChange={(e) => setMetadataURL(e.target.value)}
            placeholder="https://idp.example.com/metadata.xml"
            autoComplete="off"
          />
        </div>
      ) : (
        <div className="field" style={{ marginTop: 12 }}>
          <label htmlFor="saml-metadata-xml">
            Metadata XML{" "}
            {data?.configured ? (
              <span
                className="text-xs text-muted-foreground mt-1.5"
                style={{ display: "inline" }}
              >
                (leave empty to keep the current metadata)
              </span>
            ) : null}
          </label>
          <Textarea
            className="mono"
            id="saml-metadata-xml"
            rows={5}
            value={metadataXML}
            onChange={(e) => setMetadataXML(e.target.value)}
            placeholder="<EntityDescriptor …>"
            spellCheck={false}
          />
          <Input
            type="file"
            accept=".xml,application/xml,text/xml"
            aria-label="Upload metadata XML"
            className="mt-2 max-w-sm"
            onChange={(e) => void readFile(e.target.files?.[0])}
          />
        </div>
      )}

      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="saml-email-attr">Email attribute</label>
          <Input
            id="saml-email-attr"
            value={emailAttr}
            onChange={(e) => setEmailAttr(e.target.value)}
            placeholder="email (blank: the NameID)"
          />
        </div>
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="saml-groups-attr">Groups attribute</label>
          <Input
            id="saml-groups-attr"
            value={groupsAttr}
            onChange={(e) => setGroupsAttr(e.target.value)}
            placeholder="groups"
          />
        </div>
      </div>

      <div className="field" style={{ marginTop: 12 }}>
        <span className="confirm-inline-label">Group to role</span>
        {rows.length === 0 ? (
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ margin: 0 }}
          >
            No mappings: everyone gets the role below.
          </p>
        ) : null}
        {rows.map((r, i) => (
          <div className="identity-row" key={i}>
            <Input
              aria-label={`Group ${i + 1}`}
              value={r.group}
              onChange={(e) => setRow(i, { group: e.target.value })}
              placeholder="DLP-Admins"
            />
            <Select
              value={r.role}
              onValueChange={(v) => setRow(i, { role: v })}
            >
              <SelectTrigger
                aria-label={`Role for group ${i + 1}`}
                className="w-[150px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {ROLES.map((o) => (
                  <SelectItem key={o.value} value={o.value}>
                    {o.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              variant="outline"
              size="icon-sm"
              type="button"
              aria-label={`Remove group ${i + 1}`}
              onClick={() => setRows((rs) => rs.filter((_, j) => j !== i))}
            >
              <Trash2 size={14} strokeWidth={2} />
            </Button>
          </div>
        ))}
        <Button
          variant="outline"
          size="sm"
          type="button"
          style={{ alignSelf: "flex-start", marginTop: 6 }}
          onClick={() =>
            setRows((rs) => [...rs, { group: "", role: "analyst" }])
          }
        >
          <Plus size={14} strokeWidth={2} /> Add a group
        </Button>
      </div>

      <div className="field">
        <label htmlFor="saml-domains">
          Allowed email domains{" "}
          <span className="text-xs text-muted-foreground mt-1.5">
            (optional)
          </span>
        </label>
        <Input
          id="saml-domains"
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
          placeholder="alpha-bank.example, alpha-bank.co.in"
        />
      </div>

      <label
        className="field"
        style={{
          display: "flex",
          flexDirection: "row",
          alignItems: "center",
          gap: 8,
        }}
      >
        <input
          type="checkbox"
          checked={provision}
          onChange={(e) => setProvision(e.target.checked)}
        />
        Create an account automatically the first time someone signs in
      </label>

      {provision ? (
        <div className="field">
          <label htmlFor="saml-role">Role for new accounts</label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger id="saml-role" className="w-full max-w-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ROLES.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      ) : null}

      <Switch
        checked={enabled}
        onChange={setEnabled}
        label={enabled ? "SAML sign-in is on" : "SAML sign-in is off"}
      />

      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}

      <div className="identity-actions" style={{ marginTop: 12 }}>
        <Button variant="default" onClick={() => void save()} disabled={saving}>
          {saving ? "Saving…" : "Save"}
        </Button>
        {data?.configured ? (
          <ConfirmButton
            className={buttonVariants({ variant: "outline" })}
            label="Remove SAML"
            armedLabel="Confirm remove"
            onConfirm={() => void remove()}
          />
        ) : null}
      </div>
    </Card>
  );
}
