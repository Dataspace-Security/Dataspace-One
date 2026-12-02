import {
  FrameAssembler,
  remoteApi,
  type CtlMessage,
  type RemoteState,
} from "./remote";

/**
 * The browser's end of a remote session: an RTCPeerConnection to the helper
 * in the person's desktop session (internal/remotehelper/peer.go).
 *
 * The browser makes the offer with two data channels, "ctl" and "screen",
 * waits for its candidates (no trickle: the control plane relays one
 * description each way), and long-polls for the device's answer. Once the
 * channels open it presents the grant token; nothing arrives before that.
 * Frames come as JPEG chunks on "screen"; a video track, if a future helper
 * sends one, is played too.
 */

export interface ViewerEvents {
  status: (text: string) => void;
  screen: (w: number, h: number, sw: number, sh: number) => void;
  frame: (bitmap: ImageBitmap) => void;
  track: (stream: MediaStream) => void;
  control: (granted: boolean) => void;
  closed: (reason: string) => void;
  /** The one-off actions this device's helper can perform ("sas",
   *  "paste"), from its welcome. A helper that predates them sends none. */
  features?: (features: string[]) => void;
  /** The device's answer to a Ctrl+Alt+Del or a paste. */
  action?: (answer: {
    kind: string;
    ok: boolean;
    reason?: string;
    chars?: number;
  }) => void;
}

export class RemoteViewer {
  private pc?: RTCPeerConnection;
  private ctl?: RTCDataChannel;
  private frames = new FrameAssembler();
  private abort = new AbortController();
  private done = false;
  private drawing = false;

  constructor(
    private readonly sessionId: string,
    private readonly token: string,
    private readonly on: ViewerEvents,
  ) {}

  async start(): Promise<void> {
    this.on.status("Getting connection details…");
    const ice = await remoteApi.ice(this.sessionId);
    const pc = new RTCPeerConnection({ iceServers: ice.ice_servers });
    this.pc = pc;
    pc.ontrack = (e) => {
      if (e.streams[0]) this.on.track(e.streams[0]);
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed") this.finish("connection_failed");
      if (pc.connectionState === "connected") this.on.status("Connected.");
    };

    const ctl = pc.createDataChannel("ctl");
    this.ctl = ctl;
    ctl.onopen = () => this.send({ t: "hello", token: this.token });
    ctl.onmessage = (e) => this.onCtl(e.data);
    ctl.onclose = () => this.finish("closed");

    const screen = pc.createDataChannel("screen");
    screen.binaryType = "arraybuffer";
    screen.onmessage = (e) => {
      const frame = this.frames.push(e.data as ArrayBuffer);
      if (frame) void this.draw(frame);
    };

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.on.status("Preparing the connection…");
    await gathered(pc, 5000);
    if (this.done) return;
    await remoteApi.postSignal(
      this.sessionId,
      "offer",
      pc.localDescription?.sdp ?? "",
    );
    this.on.status("Waiting for the device to answer…");
    await this.awaitAnswer();
  }

  private async awaitAnswer(): Promise<void> {
    let after = 0;
    while (!this.done) {
      let batch: {
        signals: { seq: number; kind: string; body?: string }[];
        state: RemoteState;
      };
      try {
        batch = await remoteApi.pollSignals(
          this.sessionId,
          after,
          this.abort.signal,
        );
      } catch (err) {
        if (this.done) return;
        throw err;
      }
      for (const s of batch.signals) {
        after = Math.max(after, s.seq);
        if (s.kind === "answer" && s.body && this.pc) {
          await this.pc.setRemoteDescription({ type: "answer", sdp: s.body });
          // One more poll acknowledges the answer, so the server drops it.
          void remoteApi
            .pollSignals(this.sessionId, after, this.abort.signal)
            .catch(() => {});
          return;
        }
        if (s.kind === "bye") {
          this.finish("device_left");
          return;
        }
      }
      if (batch.state !== "accepted" && batch.state !== "active") {
        this.finish("ended");
        return;
      }
    }
  }

  private onCtl(raw: unknown) {
    if (typeof raw !== "string") return;
    let m: CtlMessage;
    try {
      m = JSON.parse(raw) as CtlMessage;
    } catch {
      return;
    }
    switch (m.t) {
      case "welcome":
        this.on.status("Connected. You can see the screen.");
        this.on.features?.(m.features ?? []);
        break;
      case "done":
        this.on.action?.({ kind: m.reason ?? "", ok: true, chars: m.chars });
        break;
      case "refused":
        this.on.action?.({ kind: "", ok: false, reason: m.reason });
        break;
      case "screen":
        this.on.screen(m.w ?? 0, m.h ?? 0, m.sw ?? 0, m.sh ?? 0);
        break;
      case "control":
        this.on.control(m.granted === true);
        break;
      case "error":
      case "bye":
        this.finish(m.reason ?? m.t);
        break;
    }
  }

  private async draw(bytes: Uint8Array) {
    // Never queue pictures behind a slow decode: drop to the newest.
    if (this.drawing) return;
    this.drawing = true;
    try {
      const bitmap = await createImageBitmap(
        new Blob([bytes as BlobPart], { type: "image/jpeg" }),
      );
      this.on.frame(bitmap);
    } catch {
      // A damaged frame; the next one replaces it.
    } finally {
      this.drawing = false;
    }
  }

  /** The connection's current round trip in milliseconds, from the
   *  browser's own WebRTC stats (the selected candidate pair), or
   *  undefined while it is not known. */
  async rttMs(): Promise<number | undefined> {
    const pc = this.pc;
    if (!pc || typeof pc.getStats !== "function") return undefined;
    try {
      const stats = await pc.getStats();
      let rtt: number | undefined;
      stats.forEach((r) => {
        const pair = r as {
          type?: string;
          state?: string;
          nominated?: boolean;
          currentRoundTripTime?: number;
        };
        if (
          pair.type === "candidate-pair" &&
          pair.state === "succeeded" &&
          pair.nominated &&
          typeof pair.currentRoundTripTime === "number"
        )
          rtt = Math.round(pair.currentRoundTripTime * 1000);
      });
      return rtt;
    } catch {
      return undefined;
    }
  }

  send(m: CtlMessage): void {
    if (this.ctl?.readyState === "open") this.ctl.send(JSON.stringify(m));
  }

  requestControl(): void {
    this.send({ t: "control_request" });
  }

  /** Sends Ctrl+Alt+Del; the device applies it only while the person has
   *  granted control. */
  secureAttention(): void {
    this.send({ t: "sas" });
  }

  /** Types text on the device (text only); the device applies it only
   *  while the person has granted control. */
  paste(text: string): void {
    this.send({ t: "paste", text });
  }

  /** Ends the connection; with bye, tells the device first. */
  close(bye = true): void {
    if (bye) this.send({ t: "bye" });
    this.finish("technician_left");
  }

  private finish(reason: string) {
    if (this.done) return;
    this.done = true;
    this.abort.abort();
    setTimeout(() => this.pc?.close(), 100);
    this.on.closed(reason);
  }
}

function gathered(pc: RTCPeerConnection, ms: number): Promise<void> {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    pc.addEventListener("icegatheringstatechange", () => {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(t);
        resolve();
      }
    });
  });
}
