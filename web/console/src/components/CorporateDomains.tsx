import { useState } from "react";
import { exceptionsApi, parseDomains } from "../lib/exceptions";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Card } from "@/components/ui/card";

/**
 * The tenant's corporate email domains: what a policy's "personal or
 * corporate account" condition compares the account signed in to Gmail,
 * Google Drive, OneDrive or Outlook against. Saved here, reaching devices
 * with the next publish, because it travels in the signed policy bundle.
 *
 * Only the account's domain is ever read on the device, never the address.
 */
export function CorporateDomainsCard({ canEdit }: { canEdit: boolean }) {
  const settings = useAsync(() => exceptionsApi.corporateDomains(), []);
  const [draft, setDraft] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  const current = settings.data?.corporate_domains ?? [];
  const text = draft ?? current.join("\n");
  const parsed = parseDomains(text);
  const changed =
    draft !== undefined && parsed.domains.join("\n") !== current.join("\n");

  const save = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      const saved = await exceptionsApi.setCorporateDomains(parsed.domains);
      setDraft(undefined);
      settings.reload();
      setMessage(
        saved.corporate_domains.length
          ? "Saved. Devices pick this up with the next policy publish."
          : "Saved. With no domains listed, only personal mail services (Gmail, Outlook.com) count as personal.",
      );
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="card settings-group">
      <h2 className="card-title">Your organisation's email domains</h2>
      <p className="text-xs text-muted-foreground mt-1.5">
        Rules about personal and corporate accounts compare the account signed
        in to Gmail, Google Drive, OneDrive or Outlook with these. For Microsoft
        365, add your tenant's <code>name.onmicrosoft.com</code> domain too.
        Anything else counts as personal; a site whose account the browser
        cannot read counts as neither.
      </p>
      {settings.loading && !settings.data ? null : canEdit ? (
        <>
          <Textarea
            aria-label="Corporate email domains, one per line"
            rows={4}
            style={{ width: "100%", boxSizing: "border-box" }}
            placeholder={"company.com\n*.company.co.in"}
            value={text}
            onChange={(e) => setDraft(e.target.value)}
          />
          {parsed.invalid.length ? (
            <p className="text-xs text-muted-foreground mt-1.5" role="alert">
              Not a domain: {parsed.invalid.join(", ")}
            </p>
          ) : null}
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            {changed ? (
              <Button
                variant="outline"
                size="sm"
                type="button"
                disabled={busy || parsed.invalid.length > 0}
                onClick={() => void save()}
              >
                Save
              </Button>
            ) : null}
            {message ? (
              <span
                className="text-xs text-muted-foreground mt-1.5"
                role="status"
              >
                {message}
              </span>
            ) : null}
          </div>
        </>
      ) : (
        <p className="text-xs text-muted-foreground mt-1.5">
          {current.length
            ? current.join(", ")
            : "None listed yet. An owner or administrator can add them here."}
        </p>
      )}
    </Card>
  );
}
