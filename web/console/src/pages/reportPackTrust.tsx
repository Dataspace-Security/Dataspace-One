import { useState } from "react";
import { Check, Copy, FileCheck2, X } from "lucide-react";
import type { ReportPack } from "../lib/api";
import { fullTime, relativeTime } from "../lib/format";
import {
  reportPackTrustApi,
  type ReportPackAttestation,
  type ReportPackSigningKey,
  type ReportProfile,
} from "../lib/api-p8";
import { useAsync, type AsyncState } from "../lib/useAsync";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Input } from "../components/ui/input";
import { Label } from "../components/ui/label";
import { Notice } from "../components/ui";

/**
 * R2: the report-pack trust chain. Two pieces, both on the Report packs
 * page: the verification facts (which key the deployment signs with, and
 * the saved report configurations it generates from, G-83/G-87) and the
 * sign-off step (who has assessed a pack, G-85). Absence of an
 * attestation shows as "not assessed", never as approval; a deployment
 * without a signing key says its packs are unsigned.
 */

/** The signing-key facts, or the honest "unsigned" state, with a copy of
 *  the public key for `dssonectl verify-report`. */
export function PackSigningKeyBlock({
  signingKey,
}: {
  signingKey: AsyncState<ReportPackSigningKey>;
}) {
  const [copied, setCopied] = useState(false);
  const data = signingKey.data;
  if (signingKey.loading && !data) {
    return (
      <div className="h-14 rounded-[8px] bg-muted/60" aria-hidden="true" />
    );
  }
  if (!data) {
    return (
      <p className="text-[13px] text-muted-foreground">
        The signing key is not available on this deployment; packs here carry
        their SHA-256 only.
      </p>
    );
  }
  if (!data.signed) {
    return (
      <p className="text-[13px] text-muted-foreground">
        Packs from this deployment are unsigned
        {data.note ? ` — ${data.note}` : ""} and cannot be verified offline.
      </p>
    );
  }
  const copy = async () => {
    await navigator.clipboard?.writeText(data.public_key ?? "");
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-[8px] border border-border bg-background px-3 py-2">
      <InfoTooltip text="The same Ed25519 key the device fleet pins to verify patch bundles; dssonectl verify-report checks a downloaded pack against it.">
        <span className="inline-flex cursor-help items-center gap-1.5 text-[13px] font-medium">
          <FileCheck2
            aria-hidden="true"
            className="size-3.5 text-tone-success-dot"
          />
          Signed with the deployment key
        </span>
      </InfoTooltip>
      <span className="font-mono text-[12px] text-muted-foreground">
        {data.key_id}
      </span>
      <InfoTooltip text="Copies the public half, so an offline check of a downloaded pack can run without this server.">
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1 rounded-[6px] px-2 py-1 text-[12px] font-medium text-link hover:bg-muted"
        >
          {copied ? (
            <Check
              aria-hidden="true"
              className="size-3 text-tone-success-dot"
            />
          ) : (
            <Copy aria-hidden="true" className="size-3" />
          )}
          {copied ? "Copied" : "Copy public key"}
        </button>
      </InfoTooltip>
    </div>
  );
}

/** The reviewer's stance on one pack (G-85): "attested" (reviewed) or
 *  "not_assessed", with an optional note. Re-attesting replaces the
 *  reviewer's row, so a pack's posture is always its most recent. */
export function AttestSheet({
  pack,
  canAttest,
  onClose,
}: {
  pack: ReportPack;
  canAttest: boolean;
  onClose: () => void;
}) {
  const atts = useAsync(
    () => reportPackTrustApi.attestations(pack.id),
    [pack.id],
  );
  const [status, setStatus] = useState<"attested" | "not_assessed">("attested");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState(false);

  const save = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await reportPackTrustApi.attest(pack.id, {
        status,
        note: note.trim() || undefined,
      });
      setDone(true);
      atts.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not record the attestation",
      );
    } finally {
      setBusy(false);
    }
  };

  const name = pack.framework_name || pack.framework_id;
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full max-w-[460px]">
        <SheetHeader>
          <SheetTitle>Assess this pack</SheetTitle>
          <SheetDescription>
            {name}, {pack.period_from} to {pack.period_to}. Your stance replaces
            your last one on re-record; it is in the audit log.
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-3 px-4 pb-4">
          {done ? (
            <Notice tone="success">Your assessment is recorded.</Notice>
          ) : (
            <>
              <div className="flex gap-2">
                {(
                  [
                    ["attested", "I have reviewed it"],
                    ["not_assessed", "Not yet assessed"],
                  ] as const
                ).map(([value, label]) => (
                  <InfoTooltip
                    key={value}
                    text={
                      value === "attested"
                        ? "Records that you have read this pack; a pack with no recorded stance shows as not assessed."
                        : "Records, honestly, that you have not reviewed it; the pack still shows as not assessed."
                    }
                  >
                    <button
                      type="button"
                      onClick={() => setStatus(value)}
                      className={cn(
                        "h-8 flex-1 rounded-[8px] border px-3 text-[13px] font-medium transition-colors",
                        status === value
                          ? "border-primary bg-primary/10 text-foreground"
                          : "border-border text-foreground-secondary hover:bg-muted",
                      )}
                    >
                      {label}
                    </button>
                  </InfoTooltip>
                ))}
              </div>
              <label className="flex flex-col gap-1">
                <InfoTooltip text="Optional; travels with the attestation row. At most 1000 characters.">
                  <Label className="cursor-help text-[12px] font-medium text-muted-foreground">
                    Note
                  </Label>
                </InfoTooltip>
                <Input
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="What you reviewed, what you relied on…"
                  className="h-9"
                />
              </label>
              {error ? <Notice tone="error">{error}</Notice> : null}
            </>
          )}
          <div className="flex items-center justify-between pt-1">
            <Button
              variant="outline"
              size="sm"
              onClick={onClose}
              disabled={busy}
              className="h-8"
            >
              <X aria-hidden="true" />
              Close
            </Button>
            {!done ? (
              <InfoTooltip
                text={
                  canAttest
                    ? "Records your stance on this pack now; your next one replaces it."
                    : "Your role cannot record an attestation on this pack."
                }
              >
                <Button
                  size="sm"
                  onClick={save}
                  disabled={busy || !canAttest}
                  className="h-8"
                >
                  {busy ? "Recording…" : "Record"}
                </Button>
              </InfoTooltip>
            ) : null}
          </div>
        </div>
        <div className="flex flex-col gap-1.5 border-t border-border px-4 py-3">
          <span className="text-[12px] font-medium text-muted-foreground">
            Recorded so far
          </span>
          {atts.loading && !atts.data ? (
            <div className="h-8 rounded-[6px] bg-muted/60" aria-hidden="true" />
          ) : atts.data && atts.data.length === 0 ? (
            <p className="text-[13px] text-muted-foreground">
              No attestation yet — this pack is not assessed.
            </p>
          ) : (
            <ul className="m-0 list-none p-0">
              {atts.data?.map((a: ReportPackAttestation) => (
                <AttestationRow key={a.id} a={a} />
              ))}
            </ul>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}

function AttestationRow({ a }: { a: ReportPackAttestation }) {
  return (
    <li className="flex items-baseline justify-between gap-3 text-[12.5px]">
      <span className="text-foreground">
        <span className="font-medium">{a.reviewer_email || a.reviewer}</span>{" "}
        {a.status === "attested" ? "— reviewed" : "— not assessed"}
        {a.note ? (
          <span className="text-muted-foreground"> · “{a.note}”</span>
        ) : null}
      </span>
      <span
        className="whitespace-nowrap text-muted-foreground"
        title={fullTime(a.recorded_at)}
      >
        {relativeTime(a.recorded_at)}
      </span>
    </li>
  );
}

/** Saved report configurations (G-87): the recurring answer to "which
 *  frameworks, over what period, in which format". A configuration change
 *  supersedes (a version bump, a history row); a rename does not. */
export function ProfilesList() {
  const profiles = useAsync(() => reportPackTrustApi.profiles(), []);
  const [open, setOpen] = useState<ReportProfile | undefined>();
  if (profiles.loading && !profiles.data) {
    return (
      <div className="h-10 rounded-[8px] bg-muted/60" aria-hidden="true" />
    );
  }
  if (!profiles.data || profiles.data.length === 0) {
    return (
      <p className="text-[13px] text-muted-foreground">
        No saved report configurations yet.
      </p>
    );
  }
  return (
    <>
      <ul className="m-0 list-none p-0">
        {profiles.data.map((p) => (
          <ProfileRow key={p.id} p={p} onOpen={() => setOpen(p)} />
        ))}
      </ul>
      {open ? (
        <ProfileDetail profile={open} onClose={() => setOpen(undefined)} />
      ) : null}
    </>
  );
}

function ProfileRow({ p, onOpen }: { p: ReportProfile; onOpen: () => void }) {
  return (
    <li className="flex items-center justify-between gap-3 border-b border-border/60 py-2 text-[13px] last:border-0">
      <InfoTooltip text="Opens the saved configuration and its version history, as recorded when packs were generated from it.">
        <button
          type="button"
          onClick={onOpen}
          className="cursor-help text-left text-foreground hover:text-link"
        >
          <span className="font-medium">{p.name}</span>{" "}
          <span className="text-muted-foreground">· version {p.version}</span>
        </button>
      </InfoTooltip>
      <span className="text-[12px] text-muted-foreground">v{p.version}</span>
    </li>
  );
}

/** One profile's current configuration and the versions it has
 *  superseded: a pack generated "from version 3" is read back exactly. */
export function ProfileDetail({
  profile,
  onClose,
}: {
  profile: ReportProfile;
  onClose: () => void;
}) {
  const versions = useAsync(
    () => reportPackTrustApi.profileVersions(profile.id),
    [profile.id],
  );
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full max-w-[480px]">
        <SheetHeader>
          <SheetTitle>{profile.name}</SheetTitle>
          <SheetDescription>
            Saved report configuration, version {profile.version}
            {profile.created_by ? ` · created by ${profile.created_by}` : ""}
          </SheetDescription>
        </SheetHeader>
        <div className="flex flex-col gap-3 px-4 pb-4">
          <pre className="m-0 overflow-x-auto rounded-[8px] border border-border bg-muted/40 p-3 font-mono text-[12px] leading-relaxed">
            {JSON.stringify(profile.config, null, 2)}
          </pre>
          {versions.data && versions.data.length > 0 ? (
            <div className="flex flex-col gap-1">
              <InfoTooltip text="Superseded configurations, kept so a pack's recorded profile version can be read back.">
                <span className="cursor-help text-[12px] font-medium text-muted-foreground">
                  Superseded versions
                </span>
              </InfoTooltip>
              <ul className="m-0 list-none p-0">
                {versions.data.map((v) => (
                  <li
                    key={v.version}
                    className="flex items-baseline justify-between gap-3 py-1 text-[12.5px]"
                  >
                    <span className="text-foreground">
                      Version {v.version}
                      {v.created_by ? (
                        <span className="text-muted-foreground">
                          {" "}
                          · {v.created_by}
                        </span>
                      ) : null}
                    </span>
                    <span className="text-muted-foreground">
                      {relativeTime(v.created_at)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-[12.5px] text-muted-foreground">
              This configuration has never been replaced.
            </p>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
