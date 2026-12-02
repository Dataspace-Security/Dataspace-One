import { useState } from "react";
import { Link } from "react-router-dom";
import {
  appliesCounts,
  appliesIntro,
  channelWords,
  coverageApi,
  protectionHeadline,
  protectionItems,
  verdictWords,
  whyWords,
  type AppliedPolicy,
} from "../lib/coverage";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/**
 * "Protection on this device" and "What applies here", for the device drawer.
 *
 * One read (GET /devices/{id}/protection) answers both: whether the machine
 * is protected the way the console says, what to fix when it is not, and
 * which policies in the bundle it runs can fire on it and why. Everything
 * shown is a fact the agent reports about itself; nothing here describes
 * what anyone did on the machine.
 */
export function DeviceProtection({ deviceId }: { deviceId: string }) {
  const p = useAsync(() => coverageApi.deviceProtection(deviceId), [deviceId], {
    refreshMs: 30_000,
  });

  if (p.loading && !p.data)
    return (
      <p className="text-xs text-muted-foreground mt-1.5">
        Checking this device's protection…
      </p>
    );
  if (p.error && !p.data)
    return (
      <p className="text-xs font-semibold text-destructive mt-1.5">
        Could not read this device's protection: {p.error}.{" "}
        <button type="button" className="linklike" onClick={p.reload}>
          Try again
        </button>
      </p>
    );
  if (!p.data) return null;

  const data = p.data;
  const headline = protectionHeadline(data);
  const items = protectionItems(data, new Date());
  const counts = appliesCounts(data.applies.policies);
  const applying = data.applies.policies.filter((x) => x.applies !== "no");
  const notHere = data.applies.policies.filter((x) => x.applies === "no");

  return (
    <>
      <section aria-labelledby="protection-head">
        <h3 className="card-title protection-head" id="protection-head">
          Protection on this device
          <Badge
            variant={badgeVariant(headline.tone)}
            className="rounded-full border-0"
          >
            <span
              className="size-1.5 shrink-0 rounded-full bg-current"
              aria-hidden="true"
            />
            {headline.label}
          </Badge>
        </h3>
        <ul className="protection-list">
          {items.map((item) => (
            <li key={item.key} className="protection-item">
              <div className="protection-item-head">
                <span className="protection-item-label">{item.label}</span>
                <Badge
                  variant={badgeVariant(item.tone)}
                  className="rounded-full border-0"
                >
                  <span
                    className="size-1.5 shrink-0 rounded-full bg-current"
                    aria-hidden="true"
                  />
                  {item.value}
                </Badge>
              </div>
              {item.note ? (
                <div
                  className="text-xs text-muted-foreground mt-1.5"
                  style={{ margin: 0 }}
                >
                  {item.note}
                </div>
              ) : null}
              {item.fix ? (
                <div className="protection-fix">
                  <strong>How to fix:</strong> {item.fix}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
        {!data.health.reported ? (
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ margin: "8px 0 0" }}
          >
            The rest — enforcement, extension, content, delivery — appears once
            the agent sends its first health report, within a minute of it
            starting. If it does not, check the agent service is running on the
            machine.
          </p>
        ) : null}
      </section>

      <section aria-labelledby="applies-head">
        <h3 className="card-title" id="applies-head">
          What applies here
          {data.applies.policies.length > 0 ? (
            <span className="muted" style={{ fontWeight: 400 }}>
              {counts.yes} apply
              {counts.conditional > 0
                ? ` · ${counts.conditional} conditionally`
                : ""}
              {counts.no > 0 ? ` · ${counts.no} not here` : ""}
            </span>
          ) : null}
        </h3>
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: "0 0 8px" }}
        >
          {appliesIntro(data)}{" "}
          {data.applies.source === "none" ||
          data.applies.policies.length === 0 ? (
            <Link to="/policies">Open Policies</Link>
          ) : null}
        </p>
        {applying.length > 0 ? (
          <ul className="applies-list">
            {applying.map((x) => (
              <AppliedRow key={x.id} policy={x} />
            ))}
          </ul>
        ) : null}
        {notHere.length > 0 ? (
          <details className="applies-not-here">
            <summary>
              {notHere.length} in the bundle{" "}
              {notHere.length === 1 ? "does" : "do"} not apply here
            </summary>
            <ul className="applies-list">
              {notHere.map((x) => (
                <AppliedRow key={x.id} policy={x} />
              ))}
            </ul>
          </details>
        ) : null}
      </section>
    </>
  );
}

/**
 * How long a device may go without checking in before it has a coverage gap.
 * A tenant setting; only an owner or admin may change it, and the server
 * audits the change.
 */
export function SilentHoursSetting({
  canEdit,
  onSaved,
}: {
  canEdit: boolean;
  onSaved?: () => void;
}) {
  const settings = useAsync(() => coverageApi.coverageSettings(), []);
  const [draft, setDraft] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  if (!settings.data) return null;
  const current = settings.data.silent_hours;
  const value = draft ?? String(current);
  const parsed = Number(value);
  const valid = Number.isInteger(parsed) && parsed >= 1 && parsed <= 720;

  const save = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      const saved = await coverageApi.setCoverageSettings(parsed);
      setDraft(undefined);
      settings.reload();
      onSaved?.();
      setMessage(
        `Saved. A device silent for more than ${saved.silent_hours} hours now has a coverage gap.`,
      );
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  if (!canEdit)
    return (
      <p className="text-xs text-muted-foreground mt-1.5">
        A device silent for more than {current} hours has a coverage gap. An
        owner or administrator can change this here.
      </p>
    );
  return (
    <div
      className="text-xs text-muted-foreground mt-1.5"
      style={{
        display: "flex",
        gap: 8,
        alignItems: "center",
        flexWrap: "wrap",
      }}
    >
      <label htmlFor="silent-hours">A device silent for more than</label>
      <Input
        id="silent-hours"
        type="number"
        min={1}
        max={720}
        style={{ width: 72 }}
        value={value}
        onChange={(e) => setDraft(e.target.value)}
      />
      <span>hours has a coverage gap.</span>
      {draft !== undefined && draft !== String(current) ? (
        <Button
          variant="outline"
          size="sm"
          type="button"
          disabled={!valid || busy}
          onClick={() => void save()}
          title={valid ? undefined : "Between 1 and 720 hours"}
        >
          Save
        </Button>
      ) : null}
      {message ? <span role="status">{message}</span> : null}
    </div>
  );
}

function AppliedRow({ policy }: { policy: AppliedPolicy }) {
  return (
    <li className="applies-item" data-applies={policy.applies}>
      <div className="protection-item-head">
        <span className="protection-item-label">{policy.name}</span>
        <span className="muted">v{policy.version}</span>
      </div>
      <div>
        {verdictWords(policy)} · {channelWords(policy.channels)}
        {policy.data_types.length > 0
          ? ` · ${policy.data_types.join(", ")}`
          : ""}
      </div>
      <div
        className="text-xs text-muted-foreground mt-1.5"
        style={{ margin: 0 }}
      >
        {policy.applies === "conditional" ? "Conditionally · " : ""}
        {whyWords(policy)}
      </div>
    </li>
  );
}
