import { useState } from "react";
import {
  addinStatus,
  downloadManifest,
  mailAddinApi,
  type IssuedMailAddinToken,
} from "../lib/mailAddin";
import { useAsync } from "../lib/useAsync";

/**
 * The Outlook add-in: checks a message against the email policies as it is
 * sent, in Outlook on Windows and Mac, the new Outlook and Outlook on the
 * web. An administrator issues the workspace's token here and deploys the
 * manifest that carries it through the Microsoft 365 admin centre.
 *
 * The token is shown once, inside the manifest. Rotating it revokes the old
 * one at once: until the new manifest is deployed, Outlook sends without
 * checking.
 */
export function OutlookAddinCard({ canEdit }: { canEdit: boolean }) {
  const view = useAsync(() => mailAddinApi.get(), []);
  const [issued, setIssued] = useState<IssuedMailAddinToken | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | undefined>();

  const has = !!view.data?.token;
  const noOrigin = view.data !== undefined && !view.data.origin;

  const issue = async () => {
    if (
      has &&
      !window.confirm(
        "Rotate the token? The add-in already deployed stops checking mail until you deploy the new manifest.",
      )
    )
      return;
    setBusy(true);
    setMessage(undefined);
    try {
      const out = await mailAddinApi.issue();
      setIssued(out);
      view.reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not issue");
    } finally {
      setBusy(false);
    }
  };

  const revoke = async () => {
    if (
      !window.confirm(
        "Revoke the token? Outlook then sends every message without checking it.",
      )
    )
      return;
    setBusy(true);
    setMessage(undefined);
    try {
      await mailAddinApi.revoke();
      setIssued(undefined);
      view.reload();
      setMessage("Revoked.");
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Could not revoke");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card settings-group">
      <h2 className="card-title">Outlook add-in</h2>
      <p className="tile-note">
        Checks each message against your email policies as it is sent, in
        Outlook for Windows and Mac, the new Outlook and Outlook on the web:
        block, warn, or send with a business reason. Recipients are read as
        their domains only. Deploy the manifest from the Microsoft 365 admin
        centre (Settings, Integrated apps, Upload custom apps).
      </p>
      <p className="tile-note" role="status">
        {addinStatus(view.data)}
      </p>
      {noOrigin ? (
        <p className="tile-note" role="alert">
          This server has no public address set (-base-url), so the add-in has
          nowhere to load from.
        </p>
      ) : null}
      {issued ? (
        <div className="tile-note" role="status">
          <p>
            Token issued. It is inside this manifest and is not shown again.
          </p>
          <button
            type="button"
            className="button button-small"
            onClick={() => downloadManifest(issued.manifest)}
          >
            Download manifest
          </button>
        </div>
      ) : null}
      {canEdit && !noOrigin ? (
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <button
            type="button"
            className="button button-small"
            disabled={busy || view.loading}
            onClick={() => void issue()}
          >
            {has ? "Rotate token" : "Issue token"}
          </button>
          {has ? (
            <button
              type="button"
              className="button button-small button-danger"
              disabled={busy}
              onClick={() => void revoke()}
            >
              Revoke
            </button>
          ) : null}
          {message ? (
            <span className="tile-note" role="status">
              {message}
            </span>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
