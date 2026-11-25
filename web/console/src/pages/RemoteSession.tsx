import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  CONSENT_LABEL,
  forgetToken,
  isLive,
  keyStaysLocal,
  normalisedPoint,
  remoteApi,
  secondsLeft,
  sessionLength,
  stateLine,
  tokenFor,
  type RemoteSession as Session,
} from "../lib/remote";
import { RemoteViewer } from "../lib/remoteViewer";
import { absoluteTime } from "../lib/format";
import { LoadError, Loading, Notice, PageHead } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";

/**
 * One remote session, from the technician's side: the wait while the person
 * decides (with the minute counting down), then the screen, and -- once the
 * person allows it -- the mouse and keyboard. Ending it here, or the person
 * pressing Disconnect on their banner, ends it for both.
 */
export function RemoteSessionPage({
  session: me,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  const [sess, setSess] = useState<Session>();
  const [error, setError] = useState<string>();
  const [, setTick] = useState(0);
  const [status, setStatus] = useState("");
  const [control, setControl] = useState<"off" | "asked" | "on">("off");
  const [closedWhy, setClosedWhy] = useState<string>();
  const [busy, setBusy] = useState(false);
  const canvas = useRef<HTMLCanvasElement>(null);
  const video = useRef<HTMLVideoElement>(null);
  const viewer = useRef<RemoteViewer | undefined>(undefined);
  const [hasToken, setHasToken] = useState(() => tokenFor(id) !== undefined);

  // The session's state: every second while it is being decided, every few
  // once connected, not at all once it has finished.
  const load = useCallback(async () => {
    try {
      const s = await remoteApi.get(id);
      setSess(s);
      setError(undefined);
      return s;
    } catch (err) {
      if (
        err &&
        typeof err === "object" &&
        "isUnauthenticated" in err &&
        (err as { isUnauthenticated: boolean }).isUnauthenticated
      ) {
        onUnauthenticated();
      }
      setError(
        err instanceof Error ? err.message : "Could not load the session",
      );
      return undefined;
    }
  }, [id, onUnauthenticated]);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const loop = async () => {
      const s = await load();
      if (stop) return;
      if (!s || isLive(s.state)) {
        const fast = !s || s.state === "requested" || s.state === "prompted";
        timer = setTimeout(loop, fast ? 1000 : 3000);
      }
    };
    void loop();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [load]);

  // The countdown redraws every second on its own.
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);

  // Connect once the person has said yes.
  const state = sess?.state;
  useEffect(() => {
    if (state !== "accepted" && state !== "active") return;
    if (viewer.current) return;
    const token = tokenFor(id);
    if (!token) return;
    const v = new RemoteViewer(id, token, {
      status: setStatus,
      screen: (w, h) => {
        if (canvas.current) {
          canvas.current.width = w;
          canvas.current.height = h;
        }
      },
      frame: (bitmap) => {
        const c = canvas.current;
        const ctx = c?.getContext("2d");
        if (c && ctx) ctx.drawImage(bitmap, 0, 0, c.width, c.height);
        bitmap.close();
      },
      track: (stream) => {
        if (video.current) video.current.srcObject = stream;
      },
      control: (granted) => setControl(granted ? "on" : "off"),
      closed: (why) => {
        setClosedWhy(why);
        setControl("off");
        void load();
      },
    });
    viewer.current = v;
    v.start().catch((err: unknown) => {
      setStatus(
        err instanceof Error ? err.message : "Could not connect to the device",
      );
    });
  }, [state, id, load]);

  // Leaving the page ends the connection, not the session record. The token
  // stays in memory until the session is ended here (or the tab reloads),
  // so coming back to the page can reconnect.
  useEffect(
    () => () => {
      viewer.current?.close();
      viewer.current = undefined;
    },
    [id],
  );

  // Input, only while the person has allowed it.
  const pending = useRef<{ x: number; y: number } | undefined>(undefined);
  const send = (m: Parameters<RemoteViewer["send"]>[0]) =>
    viewer.current?.send(m);
  const point = (e: { clientX: number; clientY: number }) =>
    normalisedPoint(
      e.clientX,
      e.clientY,
      canvas.current!.getBoundingClientRect(),
    );
  const controlling = control === "on";

  const end = async () => {
    setBusy(true);
    viewer.current?.close();
    try {
      setSess(await remoteApi.end(id));
      forgetToken(id);
      setHasToken(false);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not end the session",
      );
    } finally {
      setBusy(false);
    }
  };

  const dispatch = async () => {
    setBusy(true);
    try {
      const out = await remoteApi.dispatch(id);
      setSess(out.session);
      setHasToken(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not connect");
    } finally {
      setBusy(false);
    }
  };

  if (!sess && error) return <LoadError message={error} onRetry={load} />;
  if (!sess) return <Loading />;

  const mine = sess.technician_id === me.user_id;
  const live = isLive(sess.state);
  const left =
    sess.state === "prompted" ? secondsLeft(sess.consent_deadline) : undefined;
  const connected = sess.state === "accepted" || sess.state === "active";
  const mayAskControl =
    sess.capabilities_requested.includes("control") && control === "off";

  return (
    <>
      <PageHead
        title={`Remote session · ${sess.hostname}`}
        subtitle={`${sess.reason || sess.ticket}${sess.reason && sess.ticket ? ` · ${sess.ticket}` : ""}`}
        actions={
          live && (mine || me.role === "owner") ? (
            <button
              type="button"
              className={buttonVariants({ variant: "outline" })}
              onClick={end}
              disabled={busy}
            >
              End session
            </button>
          ) : (
            <Link className={buttonVariants({ variant: "outline" })} to="/remote">
              All sessions
            </Link>
          )
        }
      />
      {error ? <Notice>{error}</Notice> : null}

      <section className="card" aria-live="polite">
        <p style={{ margin: 0 }}>
          <strong>{stateLine(sess)}</strong>
          {left !== undefined ? ` ${left} s left.` : ""}
        </p>
        {connected && status ? (
          <p className="tile-note" style={{ margin: "4px 0 0" }}>
            {status}
            {closedWhy ? ` (${closedWhy.replace(/_/g, " ")})` : ""}
          </p>
        ) : null}
        {live && mine && !hasToken && sess.dispatched_at ? (
          <Notice tone="warning">
            This session's key was kept only in the tab that started it, and
            this page was reloaded. End this session and start a new one.
          </Notice>
        ) : null}
        {sess.unattended &&
        sess.consent === "unattended" &&
        !sess.dispatched_at &&
        mine ? (
          <div className="approval-actions">
            <button
              type="button"
              className={buttonVariants({ variant: "default" })}
              onClick={dispatch}
              disabled={busy}
            >
              Connect now
            </button>
          </div>
        ) : null}
        {sess.unattended && sess.consent === "pending" ? (
          <p className="tile-note">
            Waiting in <Link to="/change-approvals">Change approvals</Link>.
          </p>
        ) : null}
      </section>

      {connected && hasToken ? (
        <section className="card">
          <div className="approval-actions" style={{ marginBottom: 8 }}>
            {mayAskControl ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={() => {
                  viewer.current?.requestControl();
                  setControl("asked");
                }}
              >
                Ask for control
              </button>
            ) : null}
            {control === "asked" ? (
              <span className="tile-note">
                Waiting for the person to allow control…
              </span>
            ) : null}
            {controlling ? (
              <Badge className="badge" data-tone="critical">
                <span className="badge-dot" aria-hidden="true" />
                you have control — click the screen to type
              </Badge>
            ) : (
              <Badge className="badge" data-tone="info">
                <span className="badge-dot" aria-hidden="true" />
                view only
              </Badge>
            )}
          </div>
          <video
            ref={video}
            autoPlay
            muted
            playsInline
            style={{ display: "none" }}
          />
          <canvas
            ref={canvas}
            className="remote-screen"
            aria-label={`The screen of ${sess.hostname}`}
            tabIndex={controlling ? 0 : -1}
            width={1280}
            height={720}
            style={{
              width: "100%",
              height: "auto",
              background: "#111",
              borderRadius: 6,
              outline: controlling ? "3px solid #dc2626" : "none",
              cursor: controlling ? "default" : "not-allowed",
            }}
            onContextMenu={(e) => controlling && e.preventDefault()}
            onPointerMove={(e) => {
              if (!controlling) return;
              const first = pending.current === undefined;
              pending.current = point(e);
              if (first)
                requestAnimationFrame(() => {
                  if (pending.current) send({ t: "mm", ...pending.current });
                  pending.current = undefined;
                });
            }}
            onPointerDown={(e) => {
              if (!controlling) return;
              e.currentTarget.focus();
              send({ t: "md", b: e.button, ...point(e) });
            }}
            onPointerUp={(e) => {
              if (controlling) send({ t: "mu", b: e.button, ...point(e) });
            }}
            onWheel={(e) => {
              if (controlling) send({ t: "wh", dy: e.deltaY });
            }}
            onKeyDown={(e) => {
              if (!controlling || keyStaysLocal(e)) return;
              e.preventDefault();
              send({ t: "kd", code: e.code, key: e.key });
            }}
            onKeyUp={(e) => {
              if (!controlling || keyStaysLocal(e)) return;
              e.preventDefault();
              send({ t: "ku", code: e.code, key: e.key });
            }}
          />
        </section>
      ) : null}

      <section className="card">
        <h2 className="card-title">Record</h2>
        <dl className="device-fields">
          <div>
            <dt>Technician</dt>
            <dd>{sess.technician_name || sess.technician_email}</dd>
          </div>
          <div>
            <dt>Asked</dt>
            <dd>{absoluteTime(sess.requested_at)}</dd>
          </div>
          <div>
            <dt>Answer</dt>
            <dd>
              {CONSENT_LABEL[sess.consent]}
              {sess.local_user ? ` · ${sess.local_user}` : ""}
            </dd>
          </div>
          <div>
            <dt>Length</dt>
            <dd>{sessionLength(sess) || "—"}</dd>
          </div>
          {sess.reason || sess.ticket ? (
            <div>
              <dt>Why</dt>
              <dd>
                {sess.reason || sess.ticket}
                {sess.ticket ? (
                  <>
                    {" ("}
                    <Link
                      to="/incidents"
                      title="Cross-reference the incident in the queue"
                    >
                      {sess.ticket}
                    </Link>
                    {")"}
                  </>
                ) : null}
              </dd>
            </div>
          ) : null}
          <div>
            <dt>Asked for</dt>
            <dd>{sess.capabilities_requested.join(", ")}</dd>
          </div>
          <div>
            <dt>Used</dt>
            <dd>{sess.capabilities_used.join(", ") || "—"}</dd>
          </div>
        </dl>
      </section>
    </>
  );
}
