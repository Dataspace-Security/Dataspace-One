import { useId, useState } from "react";
import { Check, Copy, Link2 } from "lucide-react";
import type { ReportPack } from "../lib/api";
import { fullTime } from "../lib/format";
import {
  linkLive,
  reportPackExtrasApi,
  type ReportPackLink,
  type SharedPackLink,
} from "../lib/api-p8";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ConfirmButton, Notice } from "../components/ui";
import { InfoTooltip } from "../components/InfoTooltip";
import { cn } from "@/lib/utils";

/** How long a shared link works: the server takes 1 to 30 days. */
export const SHARE_EXPIRY_CHOICES: { days: number; label: string }[] = [
  { days: 1, label: "1 day" },
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
];

export const SHARE_HINT =
  "Makes a link that downloads this one file until it expires, to copy and pass to an auditor. No email is sent; making it, every download and any revoke are recorded in the audit log.";

/** The link's full address: the server's, or this console's own origin. */
export function sharedURL(r: SharedPackLink): string {
  return r.url ?? `${window.location.origin}${r.path}`;
}

/**
 * RP-2: share an existing pack on demand. Choose an expiry (and, if you
 * like, who it is for), make the link, copy it; the pack's live links are
 * listed with their expiry, each with Revoke, which stops it at once. It
 * needs no mail relay. The address is shown once, right after it is made:
 * the server keeps only a hash of it.
 */
export function SharePackSheet({
  pack,
  links,
  onClose,
  onChanged,
}: {
  pack: ReportPack;
  /** Every link recorded for this pack, emailed and shared. */
  links: ReportPackLink[];
  onClose: () => void;
  /** After a link is made or revoked, so the list re-reads. */
  onChanged?: () => void;
}) {
  const [days, setDays] = useState(7);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [made, setMade] = useState<SharedPackLink | undefined>();
  const [copied, setCopied] = useState(false);
  const labelId = useId();
  const live = links.filter((l) => linkLive(l));
  const ended = links.length - live.length;
  const name = pack.framework_name || pack.framework_id;

  const create = async () => {
    setBusy(true);
    setError(undefined);
    setCopied(false);
    try {
      const r = await reportPackExtrasApi.shareLink(pack.id, {
        days,
        label: label.trim() || undefined,
      });
      setMade(r);
      setLabel("");
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not make the link");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open onOpenChange={(o) => o || onClose()}>
      <SheetContent side="right" className="p-0 sm:max-w-[480px]">
        <SheetHeader className="border-b border-border">
          <SheetTitle>Share · {name}</SheetTitle>
          <SheetDescription>
            {pack.period_from} to {pack.period_to}. A link downloads this file
            only, until it expires or you revoke it. No email is sent: copy it
            and pass it on.
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-5 overflow-y-auto p-4">
          <form
            className="flex flex-col gap-3.5"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy) void create();
            }}
          >
            <div className="flex flex-col gap-1.5">
              <Label htmlFor={labelId} className="text-xs">
                Who it&rsquo;s for{" "}
                <span className="font-normal text-muted-foreground">
                  (optional)
                </span>
              </Label>
              <Input
                id={labelId}
                value={label}
                maxLength={120}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. Statutory auditor"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium">Expires after</span>
              <div
                role="radiogroup"
                aria-label="Expires after"
                className="inline-flex w-fit rounded-lg border border-border bg-muted p-0.5"
              >
                {SHARE_EXPIRY_CHOICES.map((c) => (
                  <button
                    key={c.days}
                    type="button"
                    role="radio"
                    aria-checked={days === c.days}
                    onClick={() => setDays(c.days)}
                    className={cn(
                      "rounded-md px-4 py-1.5 text-[13px] font-semibold whitespace-nowrap",
                      days === c.days
                        ? "bg-primary text-primary-foreground shadow-sm"
                        : "text-foreground-secondary hover:text-foreground",
                    )}
                  >
                    {c.label}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <InfoTooltip text={SHARE_HINT}>
                <span className="inline-flex">
                  <Button
                    type="submit"
                    intent="primary"
                    size="sm"
                    disabled={busy}
                  >
                    <Link2 aria-hidden="true" />
                    {busy ? "Making the link…" : "Make link"}
                  </Button>
                </span>
              </InfoTooltip>
            </div>
            {error ? (
              <div role="alert">
                <Notice>{error}</Notice>
              </div>
            ) : null}
          </form>

          {made ? (
            <div
              className="flex flex-col gap-2 rounded-lg border border-border bg-background p-3"
              role="status"
            >
              <span className="text-[13px] font-medium">
                Link for {made.link.recipient}, working until{" "}
                {fullTime(made.link.expires_at)}
              </span>
              <div className="flex items-center gap-2">
                <Input
                  readOnly
                  aria-label="Shared link"
                  value={sharedURL(made)}
                  onFocus={(e) => e.currentTarget.select()}
                  className="font-mono text-[12px]"
                />
                <InfoTooltip text="Copies the link. It is shown only now; if you lose it, revoke it and make another.">
                  <Button
                    type="button"
                    size="sm"
                    intent="neutral"
                    onClick={() => {
                      void navigator.clipboard
                        ?.writeText(sharedURL(made))
                        .then(() => setCopied(true));
                    }}
                  >
                    {copied ? (
                      <Check aria-hidden="true" />
                    ) : (
                      <Copy aria-hidden="true" />
                    )}
                    {copied ? "Copied" : "Copy link"}
                  </Button>
                </InfoTooltip>
              </div>
              <span className="text-[12.5px] text-foreground-secondary">
                Anyone with it can download this file until then. It is shown
                only once: copy it now.
              </span>
            </div>
          ) : null}

          <section aria-label="Live links" className="flex flex-col gap-2">
            <h3 className="text-[13px] font-semibold">Live links</h3>
            {live.length === 0 ? (
              <p className="text-[13px] text-foreground-secondary">
                No link to this pack works right now.
              </p>
            ) : (
              <ul className="m-0 flex list-none flex-col divide-y divide-border p-0">
                {live.map((l) => (
                  <LiveLinkRow key={l.id} link={l} onChanged={onChanged} />
                ))}
              </ul>
            )}
            {ended > 0 ? (
              <p className="text-[12.5px] text-muted-foreground">
                {ended} earlier {ended === 1 ? "link has" : "links have"}{" "}
                expired or been revoked.
              </p>
            ) : null}
          </section>
        </div>
      </SheetContent>
    </Sheet>
  );
}

function LiveLinkRow({
  link: l,
  onChanged,
}: {
  link: ReportPackLink;
  onChanged?: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const shared = l.kind === "shared";
  return (
    <li className="flex flex-col gap-1 py-2 text-[13px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 font-medium">{l.recipient}</span>
        <span className="text-[12px] text-muted-foreground">
          {shared
            ? `shared${l.created_by_email ? ` by ${l.created_by_email}` : ""}`
            : "emailed by a schedule"}
        </span>
        <span className="ml-auto">
          <InfoTooltip text="Stops this link working now. The file stays in History; the revoke is recorded in the audit log.">
            <span className="inline-flex">
              <ConfirmButton
                label={busy ? "Revoking…" : "Revoke"}
                armedLabel="Confirm revoke"
                danger
                disabled={busy}
                onConfirm={() => {
                  setBusy(true);
                  setError(undefined);
                  reportPackExtrasApi
                    .revokeLink(l.id)
                    .then(() => onChanged?.())
                    .catch((err: unknown) =>
                      setError(
                        err instanceof Error
                          ? err.message
                          : "Could not revoke the link",
                      ),
                    )
                    .finally(() => setBusy(false));
                }}
              />
            </span>
          </InfoTooltip>
        </span>
      </div>
      <span className="text-[12.5px] text-foreground-secondary tabular-nums">
        Expires {fullTime(l.expires_at)} ·{" "}
        {l.downloads === 0
          ? "not downloaded yet"
          : `downloaded ${l.downloads} ${l.downloads === 1 ? "time" : "times"}`}
      </span>
      {error ? <span className="text-destructive">{error}</span> : null}
    </li>
  );
}
