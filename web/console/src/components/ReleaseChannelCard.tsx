import { useEffect, useState } from "react";
import { request } from "../lib/api";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";

/**
 * The workspace's release channel (PRD 31): stable, or beta when the
 * operator has offered it. Beta agent builds can be rolled out only on beta,
 * and beta entries in "What changed" are shown only there. Moving back to
 * stable is always allowed. Shown only when beta is offered or already
 * chosen: a stable workspace with no offer has nothing to decide.
 */

export interface ReleaseChannel {
  channel: "stable" | "beta";
  beta_available: boolean;
}

export const releaseChannelApi = {
  get: () => request<ReleaseChannel>("/api/v1/release-channel"),
  set: (channel: "stable" | "beta") =>
    request<{ channel: string }>("/api/v1/release-channel", {
      method: "PUT",
      body: JSON.stringify({ channel }),
    }),
};

export function ReleaseChannelCard({
  canEdit,
  api = releaseChannelApi,
}: {
  canEdit: boolean;
  api?: typeof releaseChannelApi;
}) {
  const [state, setState] = useState<ReleaseChannel | undefined>();
  const [note, setNote] = useState<
    { text: string; tone: "error" | "success" } | undefined
  >();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .get()
      .then((s) => !cancelled && setState(s))
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [api]);

  if (!state || (!state.beta_available && state.channel === "stable"))
    return null;
  const next = state.channel === "beta" ? "stable" : "beta";
  const change = async () => {
    setBusy(true);
    setNote(undefined);
    try {
      await api.set(next);
      setState({ ...state, channel: next });
      setNote({
        text:
          next === "beta"
            ? "This workspace is on the beta channel. Beta agent builds can now be rolled out."
            : "This workspace is back on stable. Beta builds can no longer be started.",
        tone: "success",
      });
    } catch (err) {
      setNote({
        text:
          err instanceof Error ? err.message : "Could not change the channel",
        tone: "error",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      className="card"
      style={{ marginTop: 20 }}
      aria-labelledby="release-channel-h"
    >
      <h2 className="card-title" id="release-channel-h">
        Release channel
      </h2>
      <p className="tile-note">
        {state.channel === "beta"
          ? "Beta: pre-release agent builds can be rolled out here, through the same rings, and What changed shows beta notes."
          : "Stable: only released agent builds can be rolled out. Beta is offered to this workspace."}
      </p>
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      {canEdit ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => void change()}
        >
          {next === "beta" ? "Move to beta" : "Move back to stable"}
        </Button>
      ) : null}
    </section>
  );
}
