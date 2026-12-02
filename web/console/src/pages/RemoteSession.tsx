import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowLeft,
  ClipboardType,
  Expand,
  Keyboard,
  NotebookPen,
  Eye,
  FileX,
  Info,
  ListTree,
  Lock,
  Monitor,
  Unplug,
  Mouse,
  ShieldCheck,
  Timer,
  Video,
  VideoOff,
} from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { motion } from "motion/react";
import { toast } from "sonner";
import { ApiError, api, type SessionInfo } from "../lib/api";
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
import {
  REMOTE_NOTE_MAX,
  REMOTE_PASTE_MAX,
  remoteNotesApi,
} from "../lib/api-p8";
import { absoluteTime, relativeTime } from "../lib/format";
import { osDisplay } from "../lib/agentInstall";
import { useAsync } from "../lib/useAsync";
import { LoadError, Notice } from "../components/ui";
import { EmptyState } from "../components/EmptyState";
import { InfoTooltip } from "../components/InfoTooltip";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { IconTile } from "@/components/ui/icon-tile";
import { cn } from "@/lib/utils";
import { OsMark } from "../components/OsMark";
import { consentChipLabel } from "./RemoteSessions";
import {
  ActivityList,
  mayReadAudit,
  sessionAuditHref,
  timesNote,
  useSessionActivity,
} from "./remoteActivity";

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
 * record card keeps the same facts as before. Ctrl+Alt+Del and clipboard
 * paste (gaps-p8, GB8) are offered when the device's helper says it can
 * perform them, and work only while the person has granted control; the
 * device reports each one to the audit log. Notes are saved to the session
 * and the audit log.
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
  // What the device's helper can do beyond input (its welcome), and the
  // action waiting for the device's answer.
  const [features, setFeatures] = useState<string[]>([]);
  const lastAction = useRef<"sas" | "paste" | undefined>(undefined);
  // The stage footer's figures, from this browser's own view of the
  // connection: the picture size, frames drawn per second, the round trip.
  const [screenSize, setScreenSize] = useState<{ w: number; h: number }>();
  const [fps, setFps] = useState<number>();
  const [rtt, setRtt] = useState<number>();
  const framesSeen = useRef(0);
  const canvas = useRef<HTMLCanvasElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const video = useRef<HTMLVideoElement>(null);
  const viewer = useRef<RemoteViewer | undefined>(undefined);
  const [hasToken, setHasToken] = useState(() => tokenFor(id) !== undefined);
  const stagger = useStaggerContainer();
  // An unknown, malformed or removed id: shown as such, never polled again.
  const [notFound, setNotFound] = useState(false);
  // Why the last read failed, and how many transient failures in a row.
  const failure = useRef<"transient" | "refused" | undefined>(undefined);
  const failures = useRef(0);
  // Bumped by Try again to restart the polling loop.
  const [attempt, setAttempt] = useState(0);

  // The session's state: every second while it is being decided, every few
  // once connected, not at all once it has finished.
  const load = useCallback(async () => {
    try {
      const s = await remoteApi.get(id);
      setSess(s);
      setError(undefined);
      failure.current = undefined;
      failures.current = 0;
      return s;
    } catch (err) {
      if (
        err &&
        typeof err === "object" &&
        "isUnauthenticated" in err &&
        (err as { isUnauthenticated: boolean }).isUnauthenticated
      ) {
        onUnauthenticated();
        failure.current = "refused";
        return undefined;
      }
      const status = err instanceof ApiError ? err.status : undefined;
      if (status === 404 || status === 400) {
        // 404: no such session in this workspace; 400: not a session id.
        setNotFound(true);
        failure.current = "refused";
        return undefined;
      }
      // Anything else may pass -- a rate limit (429), a refusal that a
      // role or step-up change can lift (403), a server error, a dropped
      // connection -- and a live session's state, countdown and end must
      // not freeze on it: keep asking, backing off.
      failure.current = "transient";
      failures.current += 1;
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
      if (s) {
        if (isLive(s.state)) {
          const fast = s.state === "requested" || s.state === "prompted";
          timer = setTimeout(loop, fast ? 1000 : 3000);
        }
      } else if (failure.current === "transient") {
        // Back off: 2, 4, 8, 16, then every 30 seconds.
        const wait = Math.min(
          30_000,
          1000 * 2 ** Math.min(failures.current, 5),
        );
        timer = setTimeout(loop, wait);
      }
    };
    void loop();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [load, attempt]);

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
        setScreenSize({ w, h });
      },
      frame: (bitmap) => {
        framesSeen.current += 1;
        const c = canvas.current;
        const ctx = c?.getContext("2d");
        if (c && ctx) ctx.drawImage(bitmap, 0, 0, c.width, c.height);
        bitmap.close();
      },
      track: (stream) => {
        if (video.current) video.current.srcObject = stream;
      },
      control: (granted) => setControl(granted ? "on" : "off"),
      features: setFeatures,
      action: (a) => {
        const kind = a.ok ? a.kind : lastAction.current;
        lastAction.current = undefined;
        if (a.ok) {
          toast.success(
            kind === "sas"
              ? "Sent Ctrl+Alt+Del to the device"
              : `Pasted ${a.chars ?? 0} ${a.chars === 1 ? "character" : "characters"} on the device`,
          );
          return;
        }
        const why =
          a.reason === "no_control"
            ? "the person hasn't allowed control"
            : a.reason === "unsupported"
              ? "this device can't receive it"
              : a.reason === "empty"
                ? "there was no text to paste"
                : "the device couldn't apply it";
        toast.error(
          `${kind === "sas" ? "Ctrl+Alt+Del" : "The paste"} wasn't sent: ${why}.`,
        );
      },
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

  // Once a second while the screen is up: frames drawn since the last
  // sample, and the connection's round trip from WebRTC's own stats.
  const screenUp = (state === "accepted" || state === "active") && hasToken;
  useEffect(() => {
    if (!screenUp) return;
    framesSeen.current = 0;
    const t = setInterval(() => {
      setFps(framesSeen.current);
      framesSeen.current = 0;
      void viewer.current?.rttMs?.().then(setRtt);
    }, 1000);
    return () => clearInterval(t);
  }, [screenUp]);

  // The device, for its system in the header and the Session card; left
  // out when it cannot be read.
  const deviceId = sess?.device_id;
  const deviceInfo = useAsync(
    () =>
      deviceId
        ? api
            .getDevice(deviceId)
            .then((r) => r.device)
            .catch(() => undefined)
        : Promise.resolve(undefined),
    [deviceId],
  );
  // The Activity card: the audit log's entries about this session.
  const canReadLog = mayReadAudit(me.role);
  const activity = useSessionActivity(
    sess,
    canReadLog,
    sess ? isLive(sess.state) : false,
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

  const sendSecureAttention = () => {
    lastAction.current = "sas";
    viewer.current?.secureAttention();
  };
  const sendClipboard = async () => {
    let text = "";
    try {
      text = (await navigator.clipboard?.readText?.()) ?? "";
    } catch {
      toast.error("The browser didn't allow reading your clipboard.");
      return;
    }
    if (!text.trim()) {
      toast.error("Your clipboard has no text to paste.");
      return;
    }
    const chars = [...text];
    if (chars.length > REMOTE_PASTE_MAX) {
      text = chars.slice(0, REMOTE_PASTE_MAX).join("");
      toast.warning(
        `Only the first ${REMOTE_PASTE_MAX.toLocaleString()} characters are pasted.`,
      );
    }
    lastAction.current = "paste";
    viewer.current?.paste(text);
  };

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

  if (notFound)
    return (
      <div className="rounded-xl border border-border bg-card p-5 shadow-sm">
        <EmptyState
          title="This session doesn't exist or was removed."
          action={
            <Link
              to="/remote"
              className={buttonVariants({ intent: "neutral", size: "sm" })}
            >
              <ArrowLeft aria-hidden="true" />
              Back to Remote sessions
            </Link>
          }
        />
      </div>
    );
  if (!sess && error)
    return (
      <LoadError message={error} onRetry={() => setAttempt((n) => n + 1)} />
    );
  if (!sess)
    return (
      <div className="flex flex-col gap-4">
        <div className="text-sm text-foreground-secondary">
          Loading the session…
        </div>
      </div>
    );

  const mine = sess.technician_id === me.user_id;
  const os = deviceInfo.data
    ? osDisplay(deviceInfo.data.OS, deviceInfo.data.OSVersion)
    : undefined;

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
    <motion.div {...stagger} className="flex flex-col gap-5">
      {/* The header (remote-session.md): the device as the title with its
          state chips beside it, the who/when/why line under it, and the way
          back on the right. */}
      <motion.div variants={StaggerChildVariants}>
        <header className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
          <div className="flex min-w-0 items-start gap-3.5">
            {os?.tone ? (
              <IconTile
                tone={os.tone}
                className="hidden size-11 shrink-0 rounded-[12px] sm:inline-flex [&_svg]:size-6"
              >
                <OsMark os={os.tone} />
              </IconTile>
            ) : (
              <span
                aria-hidden="true"
                className="hidden size-11 shrink-0 items-center justify-center rounded-[10px] bg-primary text-primary-foreground shadow-sm sm:inline-flex"
              >
                <Monitor className="size-5" />
              </span>
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="m-0 text-[20px] font-semibold tracking-tight text-foreground sm:text-2xl">
                  <span className="sr-only">Remote session · </span>
                  {sess.hostname}
                </h1>
                {/* "Live" is a session in progress (remote-session.html);
                    one still waiting for consent is not live yet. */}
                {sess.state === "active" ? (
                  <StatusChip tone="danger">Live</StatusChip>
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
                      {sess.consent === "accepted"
                        ? "Consent accepted"
                        : CONSENT_LABEL[sess.consent]}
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
                        : "The screen was recorded; the banner told the person, and the recording is kept for the workspace's recording retention."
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
                  <InfoTooltip text="This session is not being recorded; only the activity log is kept.">
                    <span>
                      <StatusChip tone="neutral" variant="outline">
                        <VideoOff aria-hidden="true" />
                        Not recorded
                      </StatusChip>
                    </span>
                  </InfoTooltip>
                )}
              </div>
              <p className="mt-1 text-sm text-foreground-secondary">
                {sess.local_user ? `${sess.local_user} · ` : ""}
                {os ? `${os.name} · ` : ""}
                started by{" "}
                {mine
                  ? `you${sess.technician_email ? ` (${sess.technician_email})` : ""}`
                  : sess.technician_name || sess.technician_email}{" "}
                <span
                  className="tabular-nums"
                  title={absoluteTime(sess.requested_at)}
                >
                  at {clock(sess.requested_at)} (
                  {relativeTime(sess.requested_at)}) ·{" "}
                </span>
                <span>
                  {sess.reason || sess.ticket || "No reason given"}
                  {sess.reason && sess.ticket ? ` · ${sess.ticket}` : ""}
                </span>
                {live && sess.dispatched_at && sess.expires_at ? (
                  <InfoTooltip text="A session can run for a fixed time at most; the server ends it then if nobody has.">
                    <span
                      tabIndex={0}
                      className="cursor-help tabular-nums"
                      title={absoluteTime(sess.expires_at)}
                    >
                      {" "}
                      · ends by {clock(sess.expires_at)} at the latest
                    </span>
                  </InfoTooltip>
                ) : null}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {/* End session lives in the toolbar while the screen is up; in
                every other live state it is here. */}
            {live &&
            (mine || me.role === "owner") &&
            !(connected && hasToken) ? (
              <InfoTooltip text="Disconnects now and removes the banner from the person's screen; the log is kept.">
                <Button intent="danger" onClick={end} disabled={busy}>
                  <Unplug aria-hidden="true" />
                  End session
                </Button>
              </InfoTooltip>
            ) : null}
            <Button intent="neutral" asChild>
              <Link to="/remote">
                <ArrowLeft aria-hidden="true" />
                All sessions
              </Link>
            </Button>
          </div>
        </header>
      </motion.div>

      {error ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{error}</Notice>
        </motion.div>
      ) : null}

      <div className="grid min-w-0 items-start gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        {/* The canvas: the toolbar, the screen, and the focus hint. */}
        <motion.div variants={StaggerChildVariants} className="min-w-0">
          <div
            ref={stage}
            className={cn(
              connected && hasToken
                ? "min-w-0"
                : live
                  ? // remote-session.html's screen frame, waiting for the screen.
                    "overflow-hidden rounded-xl border border-[#1e293b] bg-[#060a12] shadow-sm [&_.text-foreground]:text-[#f1f5f9] [&_.text-foreground-secondary]:text-[#94a3b8]"
                  : "overflow-hidden rounded-xl border border-border bg-card shadow-sm",
              fullscreen && "bg-black p-4",
            )}
          >
            {connected && hasToken ? (
              <div
                className="flex flex-col gap-3"
                onContextMenu={(e) => controlling && e.preventDefault()}
              >
                <div
                  role="toolbar"
                  aria-label="Session controls"
                  className="flex min-h-[52px] flex-wrap items-center gap-2.5 rounded-lg border border-border bg-card px-3 py-2 shadow-sm"
                >
                  <span className="inline-flex items-center gap-1.5 text-sm font-semibold">
                    <span
                      aria-hidden="true"
                      className="inline-block size-2 rounded-full bg-tone-danger-dot motion-safe:animate-pulse"
                    />
                    Live
                    <span className="inline-flex items-center gap-1 font-mono text-[13px] tabular-nums">
                      <Timer
                        aria-hidden="true"
                        className="size-3.5 text-foreground-secondary"
                      />
                      {elapsed}
                    </span>
                  </span>
                  <span aria-hidden="true" className="h-4 w-px bg-border" />
                  <div
                    className="inline-flex items-center gap-0.5 rounded-lg border border-border bg-muted/50 p-[3px]"
                    role="group"
                    aria-label="Access level"
                  >
                    <span
                      aria-pressed={control !== "on"}
                      className={cn(
                        "inline-flex h-[30px] items-center gap-1.5 rounded-md px-3 text-[13px]",
                        control !== "on"
                          ? "bg-primary font-semibold text-primary-foreground shadow-sm"
                          : "text-foreground-secondary",
                      )}
                    >
                      <Eye aria-hidden="true" className="size-3.5" />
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
                            "inline-flex h-[30px] items-center gap-1.5 rounded-md px-3 text-[13px] disabled:opacity-60",
                            controlling
                              ? "bg-primary font-semibold text-primary-foreground shadow-sm"
                              : "text-foreground-secondary hover:bg-muted",
                          )}
                        >
                          <Mouse aria-hidden="true" className="size-3.5" />
                          Control
                        </button>
                      </InfoTooltip>
                    ) : null}
                  </div>
                  <span aria-hidden="true" className="h-4 w-px bg-border" />
                  {/* The design's File transfer button, off: the console has
                    no way to move files in a session, so it says so. */}
                  <InfoTooltip text="File transfer isn't available in a console session, so no file can be moved to or from this device here.">
                    <span
                      tabIndex={0}
                      className="inline-flex"
                      data-slot="files-disabled"
                    >
                      <Button
                        variant="outline"
                        size="sm"
                        intent="neutral"
                        disabled
                        aria-label="File transfer, not available"
                      >
                        <FileX aria-hidden="true" />
                        <span className="hidden sm:inline">File transfer</span>
                      </Button>
                    </span>
                  </InfoTooltip>
                  {features.includes("sas") ? (
                    <InfoTooltip
                      text={
                        controlling
                          ? "Sends Ctrl+Alt+Del to the device as a key press; what opens depends on its desktop. Recorded in the audit log."
                          : "Needs control: ask the person to allow control first."
                      }
                    >
                      <span
                        tabIndex={controlling ? -1 : 0}
                        className="inline-flex"
                      >
                        <Button
                          variant="outline"
                          size="sm"
                          intent="help"
                          disabled={!controlling}
                          onClick={sendSecureAttention}
                        >
                          <Keyboard aria-hidden="true" />
                          <span className="hidden sm:inline">Ctrl+Alt+Del</span>
                          <span className="sr-only sm:hidden">
                            Ctrl+Alt+Del
                          </span>
                        </Button>
                      </span>
                    </InfoTooltip>
                  ) : null}
                  {features.includes("paste") ? (
                    <InfoTooltip
                      text={
                        controlling
                          ? `Pastes text from your clipboard on the device; text only, up to ${REMOTE_PASTE_MAX.toLocaleString()} characters, and each paste is logged.`
                          : "Needs control: ask the person to allow control first."
                      }
                    >
                      <span
                        tabIndex={controlling ? -1 : 0}
                        className="inline-flex"
                      >
                        <Button
                          variant="outline"
                          size="sm"
                          intent="export"
                          disabled={!controlling}
                          onClick={() => void sendClipboard()}
                        >
                          <ClipboardType aria-hidden="true" />
                          <span className="hidden sm:inline">Clipboard</span>
                          <span className="sr-only sm:hidden">Clipboard</span>
                        </Button>
                      </span>
                    </InfoTooltip>
                  ) : null}
                  {control === "asked" ? (
                    <span className="text-[12.5px] text-foreground-secondary">
                      Waiting for the person to allow control…
                    </span>
                  ) : null}
                  <span className="ml-auto flex items-center gap-1.5">
                    <InfoTooltip text="Shows the remote screen full screen; press Esc to come back.">
                      <Button
                        variant="outline"
                        size="icon-sm"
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
                          size="sm"
                          intent="danger"
                          onClick={end}
                          disabled={busy}
                        >
                          <Unplug aria-hidden="true" />
                          End session
                        </Button>
                      </InfoTooltip>
                    ) : null}
                  </span>
                </div>

                {/* The remote screen: the JPEG frames, drawn onto the canvas.
                  When the canvas has focus the keyboard goes to the device. */}
                <div
                  className="relative overflow-hidden rounded-xl border border-[#1e293b] bg-[#060a12] shadow-sm"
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
                {/* The stage footer: this browser's own figures for the
                  connection (WebRTC is always encrypted), and who sees the
                  banner. */}
                <div
                  data-slot="stage-footer"
                  className="-mt-1 flex min-w-0 items-center gap-3.5 overflow-hidden px-1 font-mono text-[12px] whitespace-nowrap text-muted-foreground"
                >
                  <InfoTooltip text="The screen and input travel over WebRTC, which is always encrypted end to end between this browser and the device.">
                    <span
                      tabIndex={0}
                      className="inline-flex cursor-help items-center gap-1"
                    >
                      <Lock aria-hidden="true" className="size-3.5" />
                      Encrypted
                    </span>
                  </InfoTooltip>
                  {screenSize ? (
                    <span
                      className="tabular-nums"
                      title="The device's screen size as sent"
                    >
                      {screenSize.w} × {screenSize.h}
                    </span>
                  ) : null}
                  {rtt !== undefined ? (
                    <span
                      className="tabular-nums"
                      title="Round trip between this browser and the device, from WebRTC's own statistics"
                    >
                      {rtt} ms
                    </span>
                  ) : null}
                  {fps !== undefined ? (
                    <span
                      className="tabular-nums"
                      title="Screen frames drawn in the last second"
                    >
                      {fps} fps
                    </span>
                  ) : null}
                  <span
                    className="ml-auto inline-flex min-w-0 items-center gap-1 truncate"
                    title={`The banner on the device's screen is what ${sess.local_user || "the person"} sees for the whole session.`}
                  >
                    <Eye aria-hidden="true" className="size-3.5 shrink-0" />
                    Banner shown to{" "}
                    {sess.local_user || "the person at the device"}
                  </span>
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
                    Keyboard is sent to the device, Esc included; only Ctrl/⌘+W
                    and Ctrl/⌘+R stay in your browser. Click outside to release
                    it.
                  </p>
                ) : null}
              </div>
            ) : (
              <div
                className={cn(
                  "flex min-h-[200px] flex-col items-center justify-center gap-3 p-6 text-center",
                  live && "aspect-video",
                )}
              >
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
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
                  >
                    Back to sessions
                  </Link>
                ) : null}
              </div>
            )}
          </div>
        </motion.div>

        <div className="flex min-w-0 flex-col gap-5">
          {/* The record: the same facts the history row shows, expanded. */}
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <section
              className="rounded-xl border border-border bg-card px-5 py-4 shadow-sm"
              aria-label="Session record"
            >
              <h2 className="m-0 mb-3 flex items-center gap-2 text-[15px] font-semibold text-foreground">
                <Info size={16} aria-hidden="true" className="text-link" />
                Session
              </h2>
              <dl className="m-0 grid grid-cols-[96px_minmax(0,1fr)] gap-x-3 gap-y-2.5 text-[13.5px] [&_dd]:m-0 [&_dd]:min-w-0 [&_dd]:break-words [&_dd]:text-foreground [&_dt]:text-foreground-secondary [&>div]:contents [&_.sub]:block [&_.sub]:text-[12.5px] [&_.sub]:text-foreground-secondary">
                <div>
                  <dt>Device</dt>
                  <dd>
                    <Link
                      to={`/devices/${sess.device_id}`}
                      className="text-link hover:underline"
                    >
                      {sess.hostname}
                    </Link>
                    {os ? (
                      <span className="sub">
                        {os.name}
                        {os.detail ? ` · ${os.detail}` : ""}
                      </span>
                    ) : null}
                  </dd>
                </div>
                <div>
                  <dt>Person</dt>
                  <dd>{sess.local_user || "No one signed in"}</dd>
                </div>
                <div>
                  <dt>Started by</dt>
                  <dd>
                    {sess.technician_name || sess.technician_email}
                    {sess.technician_name && sess.technician_email ? (
                      <span className="sub">{sess.technician_email}</span>
                    ) : null}
                    <span
                      className="sub tabular-nums"
                      title={absoluteTime(sess.requested_at)}
                    >
                      {mine ? `${roleLabel(me.role)} · ` : "Asked "}
                      {askedAt(sess.requested_at)}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt>Consent</dt>
                  <dd>
                    <StatusChip tone={statusToneOf(consentTone(sess.consent))}>
                      {consentChipLabel(sess)}
                    </StatusChip>
                    {sess.capabilities_granted.length ? (
                      <span className="sub mt-1">
                        Allowed {sess.capabilities_granted.join(", ")}
                      </span>
                    ) : null}
                  </dd>
                </div>
                <div>
                  <dt>Length</dt>
                  <dd>{sessionLength(sess) || "—"}</dd>
                </div>
                {sess.reason || sess.ticket ? (
                  <div>
                    <dt>Reason</dt>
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
                <div>
                  <dt>Recording</dt>
                  <dd>
                    {sess.recorded
                      ? sess.recording_expires_at
                        ? `On · kept until ${absoluteTime(sess.recording_expires_at)}`
                        : "On"
                      : "Off · only the activity log is kept"}
                  </dd>
                </div>
                <div>
                  <dt>Session ID</dt>
                  <dd className="mono text-[12.5px]">{sess.id}</dd>
                </div>
              </dl>
            </section>
          </motion.div>

          {/* remote-session.html's Activity card: the session's audit trail. */}
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <section
              className="rounded-xl border border-border bg-card px-5 py-4 shadow-sm"
              aria-label="Activity"
            >
              <div className="flex items-center gap-2">
                <h2 className="m-0 flex items-center gap-2 text-[15px] font-semibold text-foreground">
                  <ListTree
                    size={16}
                    aria-hidden="true"
                    className="text-link"
                  />
                  Activity
                </h2>
                {activity.source === "audit" ? (
                  <InfoTooltip text="Every line is also an entry in the tamper-evident audit log.">
                    <span
                      tabIndex={0}
                      className="ml-auto cursor-help text-[12.5px] text-muted-foreground"
                    >
                      Also in the audit log
                    </span>
                  </InfoTooltip>
                ) : null}
              </div>
              {activity.loading ? (
                <p className="mt-2 text-[13px] text-foreground-secondary">
                  Loading the activity…
                </p>
              ) : (
                <>
                  <ActivityList items={activity.items} />
                  {activity.source === "times" ? (
                    <p className="mt-2 text-[12.5px] text-muted-foreground">
                      {timesNote(canReadLog, activity.error)}
                    </p>
                  ) : null}
                </>
              )}
              {canReadLog ? (
                <Link
                  to={sessionAuditHref(sess.id)}
                  className="mt-2 inline-block text-[13px] font-medium text-link underline-offset-2 hover:underline"
                >
                  Open in the Audit log →
                </Link>
              ) : null}
            </section>
          </motion.div>

          {/* remote-session.html's Notes card (GB8): what was found and changed,
          saved to the session and the audit log. */}
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <SessionNotes
              sessionId={sess.id}
              person={sess.local_user || "the person"}
              mayWrite={mine || me.role === "owner" || me.role === "admin"}
            />
          </motion.div>

          {/* The status card, below the mockup's Session card: where the state
          machine's words land, announced. */}
          <motion.div variants={StaggerChildVariants} className="min-w-0">
            <section
              aria-live="polite"
              className="rounded-xl border border-border bg-card px-5 py-4 shadow-sm"
            >
              <h2 className="m-0 mb-2 flex items-center gap-2 text-[15px] font-semibold text-foreground">
                <Activity size={16} aria-hidden="true" className="text-link" />
                Status
              </h2>
              <p className="m-0 text-sm text-foreground">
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
                  This session's key was kept only in the tab that started it,
                  and this page was reloaded. End this session and start a new
                  one.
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
        </div>
      </div>
    </motion.div>
  );
}

/** HH:MM in the browser's time zone. */
function clock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}

/** "owner" → "Owner". */
function roleLabel(role: string): string {
  const w = role.replace(/[_-]+/g, " ");
  return w ? w[0]!.toUpperCase() + w.slice(1) : role;
}

/** HH:MM today, or "27 Nov, HH:MM" on another day, in 24-hour form. */
export function askedAt(iso: string, now: Date = new Date()): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const time = d.toLocaleTimeString("en-GB", {
    hour: "2-digit",
    minute: "2-digit",
  });
  if (d.toDateString() === now.toDateString()) return time;
  return `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short" })}, ${time}`;
}

/**
 * The Notes card: saved notes, oldest first, and (for the technician and
 * admins) a box to add one. Each save is a new entry in the session's log
 * and in the audit log; the person at the device never sees it.
 */
function SessionNotes({
  sessionId,
  person,
  mayWrite,
}: {
  sessionId: string;
  person: string;
  mayWrite: boolean;
}) {
  const notes = useAsync(() => remoteNotesApi.list(sessionId), [sessionId]);
  const [draft, setDraft] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string>();
  const len = [...draft].length;
  const save = async () => {
    setSaving(true);
    setError(undefined);
    try {
      await remoteNotesApi.add(sessionId, draft.trim());
      setDraft("");
      notes.reload();
      toast.success("Note saved to the session log");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the note");
    } finally {
      setSaving(false);
    }
  };
  const list = notes.data ?? [];
  return (
    <section
      className="rounded-xl border border-border bg-card px-5 py-4 shadow-sm"
      aria-label="Notes"
    >
      <h2 className="m-0 mb-2 flex items-center gap-2 text-[15px] font-semibold text-foreground">
        <NotebookPen size={16} aria-hidden="true" className="text-link" />
        Notes
      </h2>
      {notes.error ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          Couldn&apos;t load the notes: {notes.error}
        </p>
      ) : list.length ? (
        <ul className="m-0 mb-3 flex list-none flex-col gap-2.5 p-0">
          {list.map((n) => (
            <li key={n.id} className="text-[13px]">
              <p className="m-0 whitespace-pre-wrap [overflow-wrap:anywhere] text-foreground">
                {n.body}
              </p>
              <span
                className="text-[12px] text-muted-foreground"
                title={absoluteTime(n.created_at)}
              >
                {n.author_email} · {askedAt(n.created_at)}
              </span>
            </li>
          ))}
        </ul>
      ) : !mayWrite && !notes.loading ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          No notes were saved for this session.
        </p>
      ) : null}
      {mayWrite ? (
        <>
          <textarea
            aria-label="Note"
            value={draft}
            maxLength={REMOTE_NOTE_MAX}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="What you found and what you changed…"
            className="min-h-[84px] w-full resize-y rounded-md border border-input bg-card px-3 py-2 text-[13px] text-foreground outline-none placeholder:text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring"
          />
          {error ? (
            <p className="m-0 mt-1 text-[12.5px] text-tone-danger-fg">
              {error}
            </p>
          ) : null}
          <div className="mt-2 flex items-center gap-2">
            <span className="text-[12px] text-muted-foreground">
              {len > REMOTE_NOTE_MAX - 200
                ? `${len.toLocaleString()} / ${REMOTE_NOTE_MAX.toLocaleString()}`
                : "Saved to the session log"}
            </span>
            <InfoTooltip
              text={`Saves the note to this session's log and the audit log; ${person} does not see it.`}
            >
              <Button
                size="sm"
                intent="neutral"
                className="ml-auto"
                disabled={saving || !draft.trim()}
                onClick={() => void save()}
              >
                {saving ? "Saving…" : "Save note"}
              </Button>
            </InfoTooltip>
          </div>
        </>
      ) : null}
    </section>
  );
}
