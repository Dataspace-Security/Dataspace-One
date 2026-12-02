import { useState } from "react";
import { Card } from "@/components/ui/card";
import { Loading, Notice, Switch } from "./ui";
import { InfoTooltip } from "./InfoTooltip";
import { GoogleMark } from "./GoogleSignInButton";
import { useAsync } from "../lib/useAsync";
import {
  GOOGLE_SWITCH_TOOLTIP,
  googleSettingNote,
  googleSignInApi,
} from "../lib/googleSignIn";

/**
 * "Allow Sign in with Google": this workspace's opt-in to the shared Google
 * button that the platform operator configures for the whole deployment.
 * Owners and admins; the save asks for step-up (handled by request()) and
 * is audited as signin.google_allowed.
 */
export function GoogleSignInCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const setting = useAsync(() => googleSignInApi.setting(), [], {
    onUnauthenticated,
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const save = async (allowed: boolean) => {
    setSaving(true);
    setError(undefined);
    try {
      await googleSignInApi.putSetting(allowed);
      setting.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  const s = setting.data;
  const note = s ? googleSettingNote(s) : undefined;
  return (
    <Card
      className="card"
      style={{ marginTop: 20 }}
      data-testid="google-signin-card"
    >
      <h2 className="card-title">
        <GoogleMark size={16} />
        Sign in with Google
      </h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        A shared Continue with Google button run by this deployment, separate
        from your own identity provider. It signs in only existing, active
        members whose Google account has the same verified email, and they keep
        their role.
      </p>
      {setting.loading && !s ? <Loading /> : null}
      {setting.error && !s ? <Notice>{setting.error}</Notice> : null}
      {s ? (
        <>
          <InfoTooltip text={GOOGLE_SWITCH_TOOLTIP}>
            <span className="inline-flex">
              <Switch
                name="google-allowed"
                checked={s.allowed}
                disabled={saving || (!s.configured && !s.allowed)}
                onChange={(v) => void save(v)}
                label="Allow Sign in with Google"
                title={
                  !s.configured && !s.allowed
                    ? "Sign in with Google isn't set up on this deployment."
                    : undefined
                }
              />
            </span>
          </InfoTooltip>
          {note ? (
            <div style={{ marginTop: 12 }}>
              <Notice tone={s.configured ? "warning" : "info"}>{note}</Notice>
            </div>
          ) : null}
          {s.effective ? (
            <p
              className="tile-note"
              style={{ marginTop: 12 }}
              data-testid="google-effective"
            >
              On: members can use Continue with Google on the sign-in page. It
              doesn&rsquo;t count as a second factor, so MFA and step-up still
              ask for their authenticator app or passkey.
            </p>
          ) : null}
        </>
      ) : null}
      {error ? <Notice>{error}</Notice> : null}
    </Card>
  );
}
