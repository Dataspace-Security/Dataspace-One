import { useState } from "react";
import {
  baseName,
  downloadRetrieval,
  itOpsApi,
  reasonProblem,
  retrievalStatusLabel,
  retrievalTerms,
  retrievalNoticeSentence,
  NOTIFY_HINT,
  retrievalTone,
  REASON_MAX,
  shortHash,
  type Retrieval,
  type RetrievalCandidate,
} from "../lib/itOps";
import { absoluteTime, formatBytes, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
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

/** The tooltips, from handleRequestRetrieval and the content handler: one
 *  path under a signed grant, sealed at rest, gone at expiry, all audited. */
export const REQUEST_HINT =
  "After you give a reason, asks the device to upload this one file under a signed grant for that path only; the copy is kept encrypted and deleted when it expires.";
export const DOWNLOAD_HINT =
  "Saves the device's copy of this file to your computer, and the download is recorded in the audit log.";

/**
 * "Original files", for the incident panel: ask the device for the file an
 * event in this incident named, and fetch the copy once it arrives.
 *
 * Only inside an open incident, only for a path the event recorded, only with
 * a reason, and only for someone holding file.retrieve once the owner has
 * switched file retrieval on. The copy is size-capped, encrypted at rest and
 * deleted when it expires; downloading it also needs the evidence grant, and
 * every request and download is audited.
 *
 * `className` styles the panel's own outer element, so a caller that frames
 * it as a card gets no empty card when there is nothing to show (the panel
 * renders null then).
 */
export function FileRetrievals({
  incidentId,
  resolved,
  className,
}: {
  incidentId: string;
  resolved: boolean;
  className?: string;
}) {
  const st = useAsync(() => itOpsApi.retrievals(incidentId), [incidentId], {
    refreshMs: 30_000,
  });
  const [asking, setAsking] = useState<RetrievalCandidate>();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const s = st.data;
  if (!s || !s.capability_enabled) return null;
  if (!s.can_retrieve && s.retrievals.length === 0) return null;

  const pending = new Set(
    s.retrievals
      .filter((r) => r.status === "requested" || r.status === "uploaded")
      .map((r) => r.event_id),
  );
  const candidates = s.candidates.filter((c) => !pending.has(c.event_id));

  const submit = async () => {
    if (!asking) return;
    setBusy(true);
    setError(undefined);
    try {
      await itOpsApi.requestRetrieval(incidentId, asking.event_id, reason);
      setAsking(undefined);
      setReason("");
      st.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not ask the device");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-label="Original files" className={className}>
      <h3 className="eyebrow">Original files</h3>
      {s.can_retrieve && !resolved ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ marginTop: 0 }}
        >
          <Hint text={NOTIFY_HINT}>
            <span tabIndex={0}>{retrievalTerms(s)}</span>
          </Hint>
        </p>
      ) : null}

      {s.can_retrieve && !resolved && candidates.length > 0 ? (
        <ul style={{ listStyle: "none", padding: 0, margin: 0 }}>
          {candidates.map((c) => (
            <li
              key={c.event_id}
              className="text-xs text-muted-foreground mt-1.5"
              style={{ margin: "4px 0" }}
            >
              <span className="path" title={c.path}>
                {baseName(c.path) || c.path}
              </span>
              {c.hostname ? ` on ${c.hostname}` : ""},{" "}
              <span title={absoluteTime(c.occurred_at)}>
                {relativeTime(c.occurred_at)}
              </span>{" "}
              {asking?.event_id === c.event_id ? null : (
                <Hint text={REQUEST_HINT}>
                  <button
                    type="button"
                    className="linklike"
                    onClick={() => {
                      setAsking(c);
                      setReason("");
                      setError(undefined);
                    }}
                  >
                    Request the original
                  </button>
                </Hint>
              )}
              {asking?.event_id === c.event_id ? (
                <div
                  className="approval-actions"
                  role="group"
                  aria-label="Request the original file"
                  style={{ marginTop: 4, flexWrap: "wrap" }}
                >
                  <Input
                    type="text"
                    aria-label="Reason (recorded in the audit log)"
                    placeholder="Reason (recorded in the audit log)"
                    maxLength={REASON_MAX}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                  <Button
                    variant="default"
                    size="sm"
                    type="button"
                    disabled={busy || !!reasonProblem(reason)}
                    onClick={() => void submit()}
                  >
                    {busy ? "Asking…" : "Ask the device"}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    disabled={busy}
                    onClick={() => setAsking(undefined)}
                  >
                    Cancel
                  </Button>
                  {reason && reasonProblem(reason) ? (
                    <p
                      className="text-xs font-semibold text-destructive mt-1.5"
                      style={{ margin: 0, width: "100%" }}
                    >
                      {reasonProblem(reason)}
                    </p>
                  ) : null}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}

      {error ? (
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: "4px 0 0" }}
        >
          {error}
        </p>
      ) : null}

      {s.retrievals.length > 0 ? (
        <ul style={{ listStyle: "none", padding: 0, margin: "8px 0 0" }}>
          {s.retrievals.map((r) => (
            <RetrievalRow key={r.id} r={r} canDownload={s.can_download} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function RetrievalRow({
  r,
  canDownload,
}: {
  r: Retrieval;
  canDownload: boolean;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  return (
    <li
      className="text-xs text-muted-foreground mt-1.5"
      style={{ margin: "6px 0" }}
    >
      <Badge variant={badgeVariant(retrievalTone(r.status))}>
        <span
          className="size-1.5 shrink-0 rounded-full bg-current"
          aria-hidden="true"
        />
        {retrievalStatusLabel(r.status)}
      </Badge>{" "}
      <span className="path" title={r.path}>
        {baseName(r.path) || r.path}
      </span>
      {r.hostname ? ` from ${r.hostname}` : ""}
      {r.size_bytes !== undefined ? ` · ${formatBytes(r.size_bytes)}` : ""}
      {r.sha256 ? (
        <>
          {" · "}
          <span className="mono" title={`SHA-256 ${r.sha256}`}>
            {shortHash(r.sha256)}
          </span>
        </>
      ) : null}
      <br />
      Asked{" "}
      <span title={absoluteTime(r.requested_at)}>
        {relativeTime(r.requested_at)}
      </span>
      {r.requested_by_email ? ` by ${r.requested_by_email}` : ""}: {r.reason}.{" "}
      {r.status !== "expired" ? `Deleted ${absoluteTime(r.expires_at)}.` : null}
      {retrievalNoticeSentence(r) ? (
        <>
          {" "}
          <Hint text={NOTIFY_HINT}>
            <span tabIndex={0}>{retrievalNoticeSentence(r)}</span>
          </Hint>
        </>
      ) : null}
      {r.error ? <span className="attention"> {r.error}</span> : null}
      {r.status === "uploaded" && canDownload ? (
        <>
          {" "}
          <Hint text={DOWNLOAD_HINT}>
            <button
              type="button"
              className="linklike"
              disabled={busy}
              onClick={() =>
                void (async () => {
                  setBusy(true);
                  setError(undefined);
                  try {
                    await downloadRetrieval(r);
                  } catch (err) {
                    setError(
                      err instanceof Error ? err.message : "Download failed",
                    );
                  } finally {
                    setBusy(false);
                  }
                })()
              }
            >
              {busy ? "Downloading…" : "Download"}
            </button>
          </Hint>
        </>
      ) : null}
      {error ? <span className="attention"> {error}</span> : null}
    </li>
  );
}
