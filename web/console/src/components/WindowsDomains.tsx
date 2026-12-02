import { useState } from "react";
import { domainsApi, validNetBIOS, type TenantDomain } from "../lib/api-p3";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { InfoTooltip } from "./InfoTooltip";
import { sentence } from "../lib/format";

/**
 * Which Windows (NetBIOS) domain each verified email domain's people sign in
 * under. A policy naming priya.n@acme.in matches a Windows sign-in
 * ACME\priya.n only when ACME is mapped to acme.in here; a bare sign-in name,
 * a local account (LAPTOP-7\priya.n) or an unmapped domain never matches an
 * address, so a carve-out for one person is never widened to a namesake.
 * Admin-only, step-up, audited; devices pick it up with the next publish.
 */
export function WindowsDomainsCard({ canEdit }: { canEdit: boolean }) {
  const domains = useAsync(
    () => (canEdit ? domainsApi.list() : Promise.resolve([])),
    [canEdit],
  );
  const verified = (domains.data ?? []).filter((d) => d.verified_at);

  return (
    <Card className="card settings-group">
      <h2 className="card-title">Windows sign-in domains</h2>
      <p className="text-xs text-muted-foreground mt-1.5">
        Windows reports a signed-in person as <code>DOMAIN\name</code>. Map the
        Windows domain your people sign in under to its verified email domain,
        and rules naming <code>name@domain</code> match them on Windows too. A
        bare sign-in name, a local account or an unmapped domain never matches
        an address. Devices pick this up with the next policy publish.
      </p>
      {!canEdit ? (
        <p className="text-xs text-muted-foreground mt-1.5">
          An owner or administrator maps these.
        </p>
      ) : domains.loading && !domains.data ? null : verified.length === 0 ? (
        <p className="text-xs text-muted-foreground mt-1.5">
          No verified domains yet. Verify one first (Get started, Verify your
          domain).
        </p>
      ) : (
        <ul className="m-0 mt-2 grid list-none gap-2 p-0">
          {verified.map((d) => (
            <WindowsDomainRow key={d.id} domain={d} onSaved={domains.reload} />
          ))}
        </ul>
      )}
    </Card>
  );
}

function WindowsDomainRow({
  domain,
  onSaved,
}: {
  domain: TenantDomain;
  onSaved: () => void;
}) {
  const current = domain.netbios_name ?? "";
  const [draft, setDraft] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();
  const text = draft ?? current;
  const next = text.trim().toUpperCase();
  const invalid = next !== "" && !validNetBIOS(next);
  const changed = draft !== undefined && next !== current;

  const save = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      await domainsApi.setNetBIOS(domain.id, next);
      setDraft(undefined);
      onSaved();
      setMessage(
        next
          ? `Saved. ${next}\\name now matches name@${domain.domain} from the next publish.`
          : "Unmapped from the next publish.",
      );
    } catch (err) {
      // The server's text is Go error style ("verify the domain before
      // mapping a Windows domain to it"); shown as a sentence.
      setMessage(
        err instanceof Error ? sentence(err.message) : "Could not save.",
      );
    } finally {
      setBusy(false);
    }
  };

  const id = `netbios-${domain.id}`;
  return (
    <li className="flex flex-wrap items-center gap-2">
      <label
        htmlFor={id}
        className="min-w-[10rem] text-sm font-medium break-all"
      >
        {domain.domain}
      </label>
      <Input
        id={id}
        aria-label={`Windows domain for ${domain.domain}`}
        className="h-8 w-40"
        placeholder="CORP"
        maxLength={15}
        value={text}
        onChange={(e) => setDraft(e.target.value)}
      />
      {changed ? (
        <InfoTooltip text="Saves the mapping after you confirm it's you; it is recorded in the Audit log and reaches devices with the next publish.">
          <Button
            variant="outline"
            size="sm"
            type="button"
            disabled={busy || invalid}
            onClick={() => void save()}
          >
            {next ? "Save" : "Remove mapping"}
          </Button>
        </InfoTooltip>
      ) : null}
      {invalid ? (
        <span className="basis-full text-xs text-muted-foreground" role="alert">
          A Windows domain is 1 to 15 characters, with no spaces or \ / : * ?
          &quot; &lt; &gt; |
        </span>
      ) : null}
      {message ? (
        <span
          className="basis-full text-xs text-muted-foreground"
          role="status"
        >
          {message}
        </span>
      ) : null}
    </li>
  );
}
