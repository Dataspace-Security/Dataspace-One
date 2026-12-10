import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ScreenShare } from "lucide-react";
import {
  remoteApi,
  requestProblem,
  type RemoteCapability,
} from "../lib/remote";
import { useAsync } from "../lib/useAsync";
import { Notice, Sheet } from "./ui";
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

/**
 * "Remote connect" in the device panel: shown when the workspace has remote
 * connect on and this person may ask, never for a retired device. It opens
 * the reason dialog; the session itself runs on its own page, which waits
 * for the person at the device to answer.
 */
export function RemoteConnectAction({
  deviceId,
  hostname,
  retired,
}: {
  deviceId: string;
  hostname: string;
  retired?: boolean;
}) {
  const settings = useAsync(() => remoteApi.settings(), []);
  const tag = useAsync(
    () =>
      settings.data?.unattended_enabled
        ? remoteApi.deviceTag(deviceId)
        : Promise.resolve({ tag: "" }),
    [deviceId, settings.data?.unattended_enabled],
  );
  const [open, setOpen] = useState(false);
  const [tagError, setTagError] = useState<string>();
  const s = settings.data;
  if (!s || !s.enabled || retired) return null;
  const tagControl =
    s.owner && s.unattended_enabled ? (
      <div
        className="text-xs text-muted-foreground mt-1.5 flex flex-wrap items-center gap-2"
        style={{ marginTop: 8 }}
      >
        <span>Unattended access:</span>
        <Select
          value={tag.data?.tag || "__none__"}
          onValueChange={async (v) => {
            setTagError(undefined);
            try {
              await remoteApi.setDeviceTag(
                deviceId,
                (v === "__none__" ? "" : v) as "" | "server" | "kiosk",
              );
              tag.reload();
            } catch (err) {
              setTagError(err instanceof Error ? err.message : "Could not tag");
            }
          }}
        >
          <SelectTrigger
            size="sm"
            aria-label="Unattended access tag"
            className="w-fit min-w-[200px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__none__">
              none (a person is always asked)
            </SelectItem>
            <SelectItem value="server">server</SelectItem>
            <SelectItem value="kiosk">kiosk</SelectItem>
          </SelectContent>
        </Select>
        {tagError ? ` ${tagError}` : null}
      </div>
    ) : null;
  if (!s.can.includes("view")) return tagControl;

  return (
    <>
      {tagControl}
      <div className="approval-actions" style={{ marginTop: 8 }}>
        <Button
          variant="outline"
          size="sm"
          type="button"
          onClick={() => setOpen(true)}
          disabled={!s.available}
          title={
            s.available
              ? undefined
              : "This deployment cannot sign remote session grants."
          }
        >
          <ScreenShare size={14} strokeWidth={2.25} aria-hidden="true" /> Remote
          connect
        </Button>
        <Link className="linklike" to={`/remote?device=${deviceId}`}>
          Session history
        </Link>
      </div>
      {open ? (
        <RemoteConnectDialog
          deviceId={deviceId}
          hostname={hostname}
          can={s.can}
          unattendedAllowed={
            s.unattended_enabled &&
            (tag.data?.tag === "server" || tag.data?.tag === "kiosk")
          }
          onClose={() => setOpen(false)}
        />
      ) : null}
    </>
  );
}

const CAPABILITY_TEXT: Record<Exclude<RemoteCapability, "view">, string> = {
  control:
    "Ask for control of the mouse and keyboard (the person decides during the session)",
  files: "File transfer (not available on devices yet)",
  shell: "Remote shell (not available on devices yet)",
};

export function RemoteConnectDialog({
  deviceId,
  hostname,
  can,
  unattendedAllowed,
  onClose,
}: {
  deviceId: string;
  hostname: string;
  can: RemoteCapability[];
  unattendedAllowed: boolean;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const [reason, setReason] = useState("");
  const [ticket, setTicket] = useState("");
  const [caps, setCaps] = useState<RemoteCapability[]>([]);
  const [unattended, setUnattended] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [pending, setPending] = useState<string>();
  const problem = requestProblem(reason, ticket);

  const start = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const out = await remoteApi.start({
        device_id: deviceId,
        reason: reason.trim(),
        ticket: ticket.trim(),
        capabilities: ["view", ...caps],
        unattended,
      });
      if (out.pending_approval) {
        setPending(out.session.id);
        return;
      }
      navigate(`/remote/${out.session.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start");
    } finally {
      setBusy(false);
    }
  };

  const offered = (["control", "files", "shell"] as const).filter((c) =>
    can.includes(c),
  );

  return (
    <Sheet
      label="Remote connect"
      panelClassName="triage-aside review-sheet sm:max-w-[640px] sm:w-[640px]"
      onClose={busy ? () => {} : onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span>Remote connect · {hostname}</span>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={onClose}
            disabled={busy}
          >
            Close
          </Button>
        </div>
        <h2 className="card-title" style={{ margin: 0 }}>
          Ask to see this screen
        </h2>
      </div>
      <div className="triage-aside-body">
        {pending ? (
          <>
            <Notice tone="info">
              Unattended sessions need a second person. Your request is waiting
              in Change approvals; once it is approved, open it from{" "}
              <Link to={`/remote/${pending}`}>the session page</Link> and
              connect.
            </Notice>
            <Button variant="outline" type="button" onClick={onClose}>
              Done
            </Button>
          </>
        ) : (
          <>
            <p
              className="text-xs text-muted-foreground mt-1.5"
              style={{ margin: 0 }}
            >
              The person at {hostname} sees your name, your organisation and the
              reason below, and chooses whether to share. No answer within a
              minute means no. You see their screen only; control is a separate
              question they answer during the session. Everything is in the
              audit log.
            </p>
            {error ? <Notice>{error}</Notice> : null}
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="remote-reason">Why are you connecting?</label>
              <Textarea
                id="remote-reason"
                rows={3}
                maxLength={500}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Outlook will not open since this morning's update"
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="remote-ticket">Ticket or incident id</label>
              <Input
                id="remote-ticket"
                maxLength={100}
                value={ticket}
                onChange={(e) => setTicket(e.target.value)}
                placeholder="INC-2041"
              />
            </div>
            {offered.map((c) => (
              <label className="checkbox-row" key={c}>
                <input
                  type="checkbox"
                  checked={caps.includes(c)}
                  disabled={c !== "control"}
                  onChange={(e) =>
                    setCaps(
                      e.target.checked
                        ? [...caps, c]
                        : caps.filter((x) => x !== c),
                    )
                  }
                />
                <span>{CAPABILITY_TEXT[c]}</span>
              </label>
            ))}
            {unattendedAllowed ? (
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={unattended}
                  onChange={(e) => setUnattended(e.target.checked)}
                />
                <span>
                  Unattended: nobody is at this server or kiosk to ask. A second
                  person must approve, and the banner still shows.
                </span>
              </label>
            ) : null}
            {caps.includes("control") ? (
              <p
                className="text-xs text-muted-foreground mt-1.5"
                style={{ margin: 0 }}
              >
                Asking for control needs you to confirm with your second factor.
              </p>
            ) : null}
            <div className="approval-actions">
              <Button
                variant="default"
                type="button"
                disabled={busy || problem !== undefined}
                title={problem}
                onClick={start}
              >
                {busy
                  ? "Asking…"
                  : unattended
                    ? "Request approval"
                    : "Ask to connect"}
              </Button>
              {problem && (reason || ticket) ? (
                <span className="text-xs text-muted-foreground mt-1.5">
                  {problem}
                </span>
              ) : null}
            </div>
          </>
        )}
      </div>
    </Sheet>
  );
}
