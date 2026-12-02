import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Crown, Gavel, Pause, UserX, Users } from "lucide-react";
import { api, type Device, type LegalHold } from "../lib/api";
import { retentionExtrasApi, type LegalHoldScopeKind } from "../lib/api-p8";
import {
  LEGAL_HOLD_CONFIRM_HINT,
  LEGAL_HOLD_COVERS,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_OFF,
  LEGAL_HOLD_OWNER_ONLY,
  LEGAL_HOLD_OWNER_ONLY_HINT,
  LEGAL_HOLD_PLACE_BODY,
  LEGAL_HOLD_PLACE_HINT,
  LEGAL_HOLD_PLACE_TITLE,
  LEGAL_HOLD_PLACED,
  LEGAL_HOLD_REASON_HINT,
  LEGAL_HOLD_REASON_LABEL,
  LEGAL_HOLD_REASON_REQUIRED,
  LEGAL_HOLD_RELEASE_BODY,
  LEGAL_HOLD_RELEASE_HINT,
  LEGAL_HOLD_RELEASE_TITLE,
  LEGAL_HOLD_RELEASED,
  LEGAL_HOLD_STATUS_HINT,
  LEGAL_HOLD_SCOPE,
  LEGAL_HOLD_SCOPE_HINT,
  badPerson,
  legalHoldScopeSummary,
  legalHoldStatus,
  parsePeople,
} from "../lib/legalHold";
import type { AsyncState } from "../lib/useAsync";
import { Notice } from "./ui";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Hint } from "@/components/ui/hint";
import { Label } from "@/components/ui/label";
import { StatusChip } from "@/components/ui/status-chip";
import { Textarea } from "@/components/ui/textarea";

/**
 * The Data retention page's legal hold card, in the retention mockup's
 * layout: a rose tile and title, a bordered state row (chip, what it means,
 * the owner's button on the right), then what a hold does.
 *
 * Behaviour is the earlier settings card's, unchanged: every
 * role reads the hold; only an owner places it (a reason is required) or
 * releases it (behind a confirm); the server asks the owner to step up,
 * which the console's step-up prompt handles. Every sentence about what a
 * hold covers comes from lib/legalHold.ts.
 */
export function RetentionLegalHoldCard({
  isOwner,
  hold,
}: {
  isOwner: boolean;
  hold: AsyncState<LegalHold | null>;
}) {
  const [placing, setPlacing] = useState(false);
  const [releasing, setReleasing] = useState(false);
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();

  // gaps-p8 (GC10): what the hold covers. Devices are read once, when the
  // owner opens the scoped choice or a scoped hold names some.
  const [scope, setScope] = useState<LegalHoldScopeKind>("workspace");
  const [peopleText, setPeopleText] = useState("");
  const [deviceIds, setDeviceIds] = useState<string[]>([]);
  const [deviceFilter, setDeviceFilter] = useState("");
  const [devices, setDevices] = useState<Device[] | undefined>();

  const current = hold.data;
  const trimmed = reason.trim();
  const people = parsePeople(peopleText);
  const personProblem = scope === "scoped" ? badPerson(people) : undefined;
  const scopeEmpty =
    scope === "scoped" && people.length + deviceIds.length === 0;

  const needDevices =
    (placing && scope === "scoped") ||
    (current?.scope === "scoped" && (current.device_ids?.length ?? 0) > 0);
  useEffect(() => {
    if (!needDevices || devices !== undefined) return;
    let live = true;
    api
      .devices()
      .then((d) => live && setDevices(d))
      .catch(() => live && setDevices([]));
    return () => {
      live = false;
    };
  }, [needDevices, devices]);
  const hostname = (id: string) =>
    devices?.find((d) => d.ID === id)?.Hostname ?? id.slice(0, 8);

  const place = async () => {
    setTouched(true);
    if (!trimmed || personProblem || scopeEmpty) return;
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    try {
      if (scope === "scoped") {
        await retentionExtrasApi.setLegalHold(trimmed, {
          scope: "scoped",
          people,
          device_ids: deviceIds,
        });
      } else {
        await api.setLegalHold(trimmed);
      }
      setPlacing(false);
      setReason("");
      setScope("workspace");
      setPeopleText("");
      setDeviceIds([]);
      setTouched(false);
      setDone(LEGAL_HOLD_PLACED);
      hold.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not place the hold");
    } finally {
      setBusy(false);
    }
  };

  const release = async () => {
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    try {
      await api.releaseLegalHold();
      setDone(LEGAL_HOLD_RELEASED);
      hold.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not release the hold",
      );
    } finally {
      setBusy(false);
      setReleasing(false);
    }
  };

  return (
    <section
      role="region"
      aria-label="Legal hold"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <div className="flex items-center gap-3">
        <span
          aria-hidden="true"
          className="inline-flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-tone-danger-bg text-tone-danger-fg [&_svg]:size-5"
        >
          <Gavel />
        </span>
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
            Legal hold
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            Freeze deletion while a legal matter is open.
          </p>
        </div>
      </div>

      {hold.error && current === undefined ? (
        <div className="mt-3">
          <Notice>{hold.error}</Notice>
        </div>
      ) : current === undefined ? null : (
        <div className="my-3 flex flex-wrap items-center gap-3 rounded-[10px] border border-border px-3.5 py-3">
          <Hint text={LEGAL_HOLD_STATUS_HINT}>
            <span
              tabIndex={0}
              data-testid="legal-hold-status"
              className="inline-flex"
            >
              <StatusChip tone={current ? "danger" : "neutral"}>
                {current ? legalHoldStatus(current) : LEGAL_HOLD_OFF}
              </StatusChip>
            </span>
          </Hint>
          <div className="min-w-[150px] flex-1">
            <b className="block text-sm font-semibold text-foreground">
              {current ? "Deletion is paused" : "No hold is active"}
            </b>
            <span className="block text-[12.5px] text-foreground-secondary">
              {current ? (
                <span data-testid="legal-hold-scope" className="block">
                  Covers:{" "}
                  <strong className="font-medium text-foreground">
                    {legalHoldScopeSummary(current)}
                  </strong>
                </span>
              ) : null}
              {current?.reason ? (
                <>
                  Reason:{" "}
                  <strong className="font-medium text-foreground">
                    {current.reason}
                  </strong>
                </>
              ) : current ? (
                "Retention deletes nothing until an owner releases it"
              ) : (
                "Retention and erasure requests run normally"
              )}
            </span>
          </div>
          {isOwner ? (
            current ? (
              <Hint text={LEGAL_HOLD_RELEASE_HINT}>
                <Button
                  type="button"
                  intent="danger"
                  size="sm"
                  className="ml-auto"
                  disabled={busy}
                  onClick={() => {
                    setDone(undefined);
                    setReleasing(true);
                  }}
                >
                  Release hold…
                </Button>
              </Hint>
            ) : (
              <Hint text={LEGAL_HOLD_PLACE_HINT}>
                <Button
                  type="button"
                  intent="neutral"
                  size="sm"
                  className="ml-auto"
                  disabled={busy}
                  onClick={() => {
                    setDone(undefined);
                    setError(undefined);
                    setPlacing(true);
                  }}
                >
                  Place hold…
                </Button>
              </Hint>
            )
          ) : (
            <Hint text={LEGAL_HOLD_OWNER_ONLY_HINT}>
              <span
                tabIndex={0}
                className="ml-auto text-[12.5px] text-foreground-secondary"
              >
                {LEGAL_HOLD_OWNER_ONLY}
              </span>
            </Hint>
          )}
        </div>
      )}

      {current?.scope === "scoped" ? (
        <div
          className="mb-3 flex flex-wrap gap-1.5 text-[12.5px]"
          aria-label="Held people and devices"
        >
          {(current.people ?? []).map((p) => (
            <span
              key={p}
              className="rounded-md border border-border bg-muted px-2 py-0.5 text-foreground"
            >
              {p}
            </span>
          ))}
          {(current.device_ids ?? []).map((id) => (
            <Link
              key={id}
              to={`/devices/${id}`}
              className="rounded-md border border-border bg-muted px-2 py-0.5 font-mono text-link underline-offset-4 hover:underline"
            >
              {hostname(id)}
            </Link>
          ))}
        </div>
      ) : null}

      {done ? (
        <div className="mb-3">
          <Notice tone="success">{done}</Notice>
        </div>
      ) : null}
      {error && !placing ? (
        <div className="mb-3">
          <Notice>{error}</Notice>
        </div>
      ) : null}

      <ul className="m-0 flex list-none flex-col gap-[7px] p-0 text-[13px] leading-[1.45] text-foreground-secondary">
        <li className="flex items-start gap-2">
          <Pause aria-hidden="true" className="mt-0.5 size-[15px] shrink-0" />
          <span>{LEGAL_HOLD_COVERS}</span>
        </li>
        <li className="flex items-start gap-2">
          <UserX aria-hidden="true" className="mt-0.5 size-[15px] shrink-0" />
          <span>{LEGAL_HOLD_ERASURE}</span>
        </li>
        <li className="flex items-start gap-2">
          <Users aria-hidden="true" className="mt-0.5 size-[15px] shrink-0" />
          <span>{LEGAL_HOLD_SCOPE}</span>
        </li>
        <li className="flex items-start gap-2">
          <Crown aria-hidden="true" className="mt-0.5 size-[15px] shrink-0" />
          <span>
            Only an owner can place or release a hold, and both are written to
            the audit log.
          </span>
        </li>
      </ul>

      <Dialog
        open={placing}
        onOpenChange={(open) => {
          if (busy) return;
          setPlacing(open);
          if (!open) {
            setReason("");
            setScope("workspace");
            setPeopleText("");
            setDeviceIds([]);
            setTouched(false);
          }
        }}
      >
        <DialogContent>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void place();
            }}
          >
            <DialogHeader>
              <DialogTitle>{LEGAL_HOLD_PLACE_TITLE}</DialogTitle>
              <DialogDescription>{LEGAL_HOLD_PLACE_BODY}</DialogDescription>
            </DialogHeader>
            <div className="mt-3 flex flex-col gap-1.5">
              <Label htmlFor="legal-hold-reason">
                {LEGAL_HOLD_REASON_LABEL}
              </Label>
              <Hint text={LEGAL_HOLD_REASON_HINT}>
                <Textarea
                  id="legal-hold-reason"
                  value={reason}
                  maxLength={500}
                  required
                  aria-invalid={touched && !trimmed ? true : undefined}
                  onChange={(e) => setReason(e.target.value)}
                  onBlur={() => setTouched(true)}
                />
              </Hint>
              {touched && !trimmed ? (
                <div className="text-[12.5px] text-foreground-secondary">
                  {LEGAL_HOLD_REASON_REQUIRED}
                </div>
              ) : null}
            </div>
            <fieldset className="mt-3 flex flex-col gap-1.5">
              <legend className="mb-1 text-sm font-medium text-foreground">
                What the hold covers
              </legend>
              <Hint text={LEGAL_HOLD_SCOPE_HINT}>
                <div
                  role="radiogroup"
                  aria-label="What the hold covers"
                  className="flex flex-wrap gap-2"
                >
                  {(
                    [
                      ["workspace", "Whole workspace"],
                      ["scoped", "Only named people and devices"],
                    ] as const
                  ).map(([value, label]) => (
                    <label
                      key={value}
                      className={`flex cursor-pointer items-center gap-2 rounded-md border px-3 py-1.5 text-[13px] ${
                        scope === value
                          ? "border-primary bg-primary/10 text-foreground"
                          : "border-border text-foreground-secondary"
                      }`}
                    >
                      <input
                        type="radio"
                        name="legal-hold-scope"
                        value={value}
                        checked={scope === value}
                        onChange={() => setScope(value)}
                        className="accent-[var(--primary)]"
                      />
                      {label}
                    </label>
                  ))}
                </div>
              </Hint>
              {scope === "scoped" ? (
                <div className="mt-2 flex flex-col gap-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="legal-hold-people">
                      People (email addresses)
                    </Label>
                    <Textarea
                      id="legal-hold-people"
                      value={peopleText}
                      placeholder="name@company.com, one per line or separated by commas"
                      aria-invalid={personProblem ? true : undefined}
                      onChange={(e) => setPeopleText(e.target.value)}
                    />
                    {personProblem ? (
                      <div
                        role="alert"
                        className="text-[12.5px] text-tone-danger-fg"
                      >
                        &ldquo;{personProblem}&rdquo; is not an email address.
                      </div>
                    ) : null}
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="legal-hold-device-filter">
                      Devices
                      {deviceIds.length ? ` (${deviceIds.length} chosen)` : ""}
                    </Label>
                    <input
                      id="legal-hold-device-filter"
                      value={deviceFilter}
                      onChange={(e) => setDeviceFilter(e.target.value)}
                      placeholder="Filter by device name"
                      className="h-8 rounded-md border border-border bg-card px-2.5 text-[13px] outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                    <div className="max-h-40 overflow-y-auto rounded-md border border-border">
                      {devices === undefined ? (
                        <div className="px-3 py-2 text-[12.5px] text-foreground-secondary">
                          Loading devices…
                        </div>
                      ) : devices.length === 0 ? (
                        <div className="px-3 py-2 text-[12.5px] text-foreground-secondary">
                          No devices to choose from.
                        </div>
                      ) : (
                        devices
                          .filter((d) =>
                            d.Hostname.toLowerCase().includes(
                              deviceFilter.trim().toLowerCase(),
                            ),
                          )
                          .slice(0, 200)
                          .map((d) => (
                            <label
                              key={d.ID}
                              className="flex cursor-pointer items-center gap-2 border-b border-border px-3 py-1.5 text-[13px] last:border-b-0"
                            >
                              <input
                                type="checkbox"
                                checked={deviceIds.includes(d.ID)}
                                onChange={(e) =>
                                  setDeviceIds((ids) =>
                                    e.target.checked
                                      ? [...ids, d.ID]
                                      : ids.filter((x) => x !== d.ID),
                                  )
                                }
                              />
                              <span className="font-mono">{d.Hostname}</span>
                              <span className="text-foreground-secondary">
                                {d.OS}
                              </span>
                            </label>
                          ))
                      )}
                    </div>
                  </div>
                  {touched && scopeEmpty ? (
                    <div
                      role="alert"
                      className="text-[12.5px] text-tone-danger-fg"
                    >
                      Name at least one person or device.
                    </div>
                  ) : null}
                </div>
              ) : null}
            </fieldset>
            {error ? (
              <div className="mt-3">
                <Notice>{error}</Notice>
              </div>
            ) : null}
            <DialogFooter className="mt-3">
              <Button
                type="button"
                intent="neutral"
                disabled={busy}
                onClick={() => setPlacing(false)}
              >
                Cancel
              </Button>
              <Hint text={LEGAL_HOLD_CONFIRM_HINT}>
                <Button
                  type="submit"
                  disabled={busy || !trimmed || !!personProblem || scopeEmpty}
                >
                  {busy ? "Placing…" : "Place hold"}
                </Button>
              </Hint>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={releasing}
        onOpenChange={(open) => {
          if (!busy) setReleasing(open);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{LEGAL_HOLD_RELEASE_TITLE}</AlertDialogTitle>
            <AlertDialogDescription>
              {LEGAL_HOLD_RELEASE_BODY}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault();
                void release();
              }}
              disabled={busy}
            >
              {busy ? "Releasing…" : "Release hold"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}
