import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import {
  ArrowLeft,
  Expand,
  Mouse,
  ShieldCheck,
  Timer,
  Video,
  VideoOff,
} from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { motion } from "motion/react";
import type { SessionInfo } from "../lib/api";
import {
  CONSENT_LABEL,
  consentTone,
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
import { absoluteTime, relativeTime } from "../lib/format";
import { LoadError, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { InfoTooltip } from "../components/InfoTooltip";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { IconTile } from "@/components/ui/icon-tile";
import { cn } from "@/lib/utils";

/**
 * One remote session, from the technician's side: the wait while the person
 * decides (with the minute counting down), then the screen, and -- once the
 * person allows it -- the mouse and keyboard. Ending it here, or the person
 * pressing Disconnect on their banner, ends it for both.
 *
 * The spec's identity header (device + consent + recording badges, the meta
 * line, All sessions back link) sits above the canvas card, whose toolbar
 * carries the live timer, the view/control switch and the session's own
 * End button; below it, the aria-live status card is where the state
 * machine's words land (the 1 s / 3 s state-keyed poll writes it). The
 * record card keeps the same facts as before. The spec's secure-attention,
 * clipboard and notes buttons are not in the agent's control protocol yet,
 * so they are not offered; ending, asking for control and watching the
 * screen are.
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
  const [fullscreen, setFullscreen] = useState(false);
  const canvas = useRef<HTMLCanvasElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const video = useRef<HTMLVideoElement>(null);
  const viewer = useRef<RemoteViewer | undefined>(undefined);
  const [hasToken, setHasToken] = useState(() => tokenFor(id) !== undefined);
  const stagger = useStaggerContainer();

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

  // Fullscreen: Esc exits natively; the state is mirrored for the toolbar.
  useEffect(() => {
    const on = () =>
      setFullscreen(document.fullscreenElement === stage.current);
    document.addEventListener("fullscreenchange", on);
    return () => document.removeEventListener("fullscreenchange", on);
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
  if (!sess)
    return (
      <div className="flex flex-col gap-4">
        <div className="text-sm text-foreground-secondary">
          Loading the session…
        </div>
      </div>
    );

  const mine = sess.technician_id === me.user_id;
  const live = isLive(sess.state);
  const left =
    sess.state === "prompted" ? secondsLeft(sess.consent_deadline) : undefined;
  const connected = sess.state === "accepted" || sess.state === "active";
  const mayAskControl =
    sess.capabilities_requested.includes("control") && control === "off";

  /* The elapsed timer, counting from the start (the spec's ticking 12:41). */
  const elapsed = (() => {
    if (!sess.started_at) return "00:00";
    const s = Math.max(
      0,
      Math.floor(
        (Date.parse(sess.ended_at ?? new Date().toISOString()) -
          Date.parse(sess.started_at)) /
          1000,
      ),
    );
    return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
  })();

  const toggleFullscreen = () => {
    if (document.fullscreenElement === stage.current)
      void document.exitFullscreen();
    else void stage.current?.requestFullscreen();
  };

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title={`Remote session · ${sess.hostname}`}
          description={
            <>
              <span className="tabular-nums">
                {relativeTime(sess.requested_at)} ·{" "}
              </span>
              {sess.reason || sess.ticket || "No reason given"}
              {sess.reason && sess.ticket ? ` · ${sess.ticket}` : ""}
            </>
          }
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {live ? (
                <StatusChip tone="danger">
                  Live
                </StatusChip>
              ) : null}
              <InfoTooltip
                text={
                  sess.consent === "accepted"
                    ? `${sess.local_user || "The person"} accepted this session.`
                    : "How this session was consented."
                }
              >
                <span>
                  <StatusChip
                    tone={statusToneOf(consentTone(sess.consent))}
                    tabIndex={0}
                  >
                    {CONSENT_LABEL[sess.consent]}
                  </StatusChip>
                </span>
              </InfoTooltip>
              {sess.recorded ? (
                <InfoTooltip
                  text={
                    // Retention is the workspace's setting (1 to 90 days),
                    // so quote this recording's own expiry when the server
                    // sends it rather than a fixed number.
                    sess.recording_expires_at
                      ? `The screen was recorded; the banner told the person, and the recording is kept until ${absoluteTime(sess.recording_expires_at)}.`
                      : "The screen was recorded; the banner told the person, and the recording is kept for the workspace's recording retention, set under Security controls."
                  }
                >
                  <span>
                    <StatusChip tone="neutral" variant="tint" dot>
                      <Video aria-hidden="true" />
                      Recorded
                    </StatusChip>
                  </span>
                </InfoTooltip>
              ) : (
                <InfoTooltip
                  text="This session is not being recorded; only the activity log is kept."
                >
                  <span>
                    <StatusChip tone="neutral" variant="tint">
                      <VideoOff aria-hidden="true" />
                      Not recorded
                    </StatusChip>
                  </span>
                </InfoTooltip>
              )}
              {live && (mine || me.role === "owner") ? (
                <InfoTooltip text="Disconnects now and removes the banner from the person's screen; the log is kept.">
                  <Button
                    variant="destructive-outline"
                    size="sm"
                    onClick={end}
                    disabled={busy}
                  >
                    End session
                  </Button>
                </InfoTooltip>
              ) : null}
              <Link
                className={buttonVariants({ variant: "outline", size: "sm" })}
                to="/remote"
              >
                <ArrowLeft aria-hidden="true" />
                All sessions
              </Link>
            </div>
          }
        />
      </motion.div>

      {error ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{error}</Notice>
        </motion.div>
      ) : null}

      {/* The canvas: the toolbar, the screen, and the focus hint. */}
      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <div
          ref={stage}
          className={cn(
            "overflow-hidden rounded-lg border border-border bg-card shadow-sm",
            fullscreen && "bg-black p-4",
          )}
        >
          {connected && hasToken ? (
            <div
              className="flex flex-col gap-2 p-3"
              onContextMenu={(e) => controlling && e.preventDefault()}
            >
              <div
                role="toolbar"
                aria-label="Session controls"
                className="flex flex-wrap items-center gap-2 rounded-md bg-muted/40 px-2.5 py-2"
              >
                <span className="inline-flex items-center gap-1.5 text-sm">
                  <span
                    aria-hidden="true"
                    className="inline-block size-2 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
                  />
                  Live
                  <span className="inline-flex items-center gap-1 font-mono text-[13px] tabular-nums">
                    <Timer aria-hidden="true" className="size-3.5 text-foreground-secondary" />
                    {elapsed}
                  </span>
                </span>
                <span aria-hidden="true" className="h-4 w-px bg-border" />
                <div
                  className="inline-flex items-center rounded-md bg-muted p-0.5"
                  role="group"
                  aria-label="Access level"
                >
                  <span
                    aria-pressed={control !== "on"}
                    className={cn(
                      "rounded px-2 py-0.5 text-xs",
                      control !== "on"
                        ? "bg-card font-medium shadow-sm"
                        : "text-foreground-secondary",
                    )}
                  >
                    View only
                  </span>
                  {/* The capability gate, as before the revamp: control is
                      offered only on a session that asked for it, and asked
                      for only while it is off (mayAskControl), never again
                      while a request is out or control is held. */}
                  {sess.capabilities_requested.includes("control") ? (
                    <InfoTooltip
                      text={
                        mayAskControl
                          ? "Asks the person to let you drive the mouse and keyboard; they can take back control at any time."
                          : control === "asked"
                            ? "Control was asked for; it starts when the person allows it."
                            : "You have control; the person can take it back at any time."
                      }
                    >
                      <button
                        type="button"
                        aria-pressed={controlling}
                        disabled={!mayAskControl && !controlling}
                        onClick={() => {
                          if (!mayAskControl) return;
                          viewer.current?.requestControl();
                          setControl("asked");
                        }}
                        className={cn(
                          "inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs disabled:opacity-60",
                          controlling
                            ? "bg-primary font-medium text-primary-foreground"
                            : "text-foreground-secondary",
                        )}
                      >
                        <Mouse aria-hidden="true" className="size-3.5" />
                        Control
                      </button>
                    </InfoTooltip>
                  ) : null}
                </div>
                <span aria-hidden="true" className="h-4 w-px bg-border" />
                {control === "asked" ? (
                  <span className="text-[12.5px] text-foreground-secondary">
                    Waiting for the person to allow control…
                  </span>
                ) : null}
                <span className="ml-auto flex items-center gap-1.5">
                  <InfoTooltip
                    text="Shows the remote screen full screen; press Esc to come back."
                  >
                    <Button
                      variant="outline"
                      size="icon-xs"
                      intent="refresh"
                      onClick={toggleFullscreen}
                      aria-label="Toggle full screen"
                    >
                      <Expand aria-hidden="true" />
                    </Button>
                  </InfoTooltip>
                  {live && (mine || me.role === "owner") ? (
                    <InfoTooltip text="Disconnects now and removes the banner from the person's screen; the log is kept.">
                      <Button
                        variant="outline"
                        size="xs"
                        intent="danger"
                        onClick={end}
                        disabled={busy}
                      >
                        End session
                      </Button>
                    </InfoTooltip>
                  ) : null}
                </span>
              </div>

              {/* The remote screen: the JPEG frames, drawn onto the canvas.
                  When the canvas has focus the keyboard goes to the device. */}
              <div
                className="relative overflow-hidden rounded-md bg-[#060a12]"
                style={{ aspectRatio: "16 / 9" }}
                role="img"
                aria-label={`The screen of ${sess.hostname}`}
              >
                <canvas
                  ref={canvas}
                  width={1280}
                  height={720}
                  aria-label={`The screen of ${sess.hostname}`}
                  tabIndex={controlling ? 0 : -1}
                  className="h-full w-full"
                  onPointerMove={(e) => {
                    if (!controlling) return;
                    const first = pending.current === undefined;
                    pending.current = point(e);
                    if (first)
                      requestAnimationFrame(() => {
                        if (pending.current)
                          send({ t: "mm", ...pending.current });
                        pending.current = undefined;
                      });
                  }}
                  onPointerDown={(e) => {
                    if (!controlling) return;
                    e.currentTarget.focus();
                    send({ t: "md", b: e.button, ...point(e) });
                  }}
                  onPointerUp={(e) => {
                    if (controlling)
                      send({ t: "mu", b: e.button, ...point(e) });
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
                {control === "asked" ? (
                  <div className="absolute left-3 top-3">
                    <StatusChip tone="info">Asking for control…</StatusChip>
                  </div>
                ) : controlling ? (
                  <div className="absolute left-3 top-3">
                    <StatusChip tone="danger">
                      You have control — click the screen to type
                    </StatusChip>
                  </div>
                ) : null}
                {closedWhy ? (
                  <div className="absolute inset-x-3 bottom-3">
                    <StatusChip tone="warning">
                      The connection closed: {closedWhy.replace(/_/g, " ")}
                    </StatusChip>
                  </div>
                ) : null}
              </div>
              <video
                ref={video}
                autoPlay
                muted
                playsInline
                style={{ display: "none" }}
              />
              {controlling ? (
                <p className="text-[12.5px] text-foreground-secondary">
                  Keyboard is sent to the device. Click outside to release
                  it; Esc is never forwarded.
                </p>
              ) : null}
            </div>
          ) : (
            <div className="flex min-h-[200px] flex-col items-center justify-center gap-3 p-6 text-center">
              <IconTile tone={sess.state === "ended" ? "orange" : "indigo"}>
                {sess.state === "denied" ||
                sess.state === "timed_out" ||
                sess.state === "ended" ? (
                  <ShieldCheck aria-hidden="true" />
                ) : (
                  <Video aria-hidden="true" />
                )}
              </IconTile>
              <div>
                <p className="m-0 text-sm font-medium text-foreground">
                  {sess.state === "denied"
                    ? `${sess.local_user ? `${sess.local_user} declined.` : "Declined."} Nothing was shared.`
                    : sess.state === "timed_out"
                      ? sess.end_reason === "device_unreachable"
                        ? `${sess.hostname} did not respond. It may be offline.`
                        : "No answer within a minute. That counts as no, and nothing was shared."
                      : sess.state === "ended"
                        ? "Session ended"
                        : "Waiting"}
                </p>
                <p className="m-0 text-[13px] text-foreground-secondary">
                  {sess.state === "ended"
                    ? `${sess.ended_by ? `Ended by ${sess.ended_by}. ` : ""}${sessionLength(sess) ? `It ran ${sessionLength(sess)}.` : ""}`
                    : stateLine(sess) +
                      (left !== undefined ? ` ${left} s left.` : "")}
                </p>
              </div>
              {sess.unattended &&
              sess.consent === "unattended" &&
              !sess.dispatched_at &&
              mine ? (
                <Button type="button" onClick={dispatch} disabled={busy}>
                  Connect now
                </Button>
              ) : null}
              {sess.state === "denied" || sess.state === "timed_out" ? (
                <Link
                  to="/remote"
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                >
                  Back to sessions
                </Link>
              ) : null}
            </div>
          )}
        </div>
      </motion.div>

      {/* The status card: where the state machine's words land, announced. */}
      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <section
          aria-live="polite"
          className="rounded-lg border border-border bg-card p-4 shadow-sm"
        >
          <p className="m-0 text-sm font-medium text-foreground">
            {stateLine(sess)}
            {left !== undefined ? ` ${left} s left.` : ""}
          </p>
          {connected && status ? (
            <p className="mt-1 text-[13px] text-foreground-secondary">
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
          {sess.unattended && sess.consent === "pending" ? (
            <p className="mt-1 text-[13px] text-foreground-secondary">
              Waiting in{" "}
              <Link
                to="/change-approvals"
                className="text-link hover:underline"
              >
                Change approvals
              </Link>
              .
            </p>
          ) : null}
        </section>
      </motion.div>

      {/* The record: the same facts the history row shows, expanded. */}
      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <section
          className="rounded-lg border border-border bg-card shadow-sm"
          aria-label="Session record"
        >
          <h2 className="border-b border-border px-4 py-3 text-sm font-semibold text-foreground">
            Record
          </h2>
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
      </motion.div>
    </motion.div>
  );
}
