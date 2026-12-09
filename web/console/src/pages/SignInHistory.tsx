import { useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import type { SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { platformApi, type SignInEvent } from "../lib/platformGaps";

const RESULT_LABEL: Record<SignInEvent["result"], string> = {
  success: "Signed in",
  failure: "Failed",
  locked: "Locked out",
  refused: "Refused",
};

const METHOD_LABEL: Record<string, string> = {
  oidc: "Single sign-on",
  saml: "SAML",
  google: "Google",
  otp: "Email code",
  passkey: "Passkey",
  local: "Password",
  ldap: "Directory (LDAP)",
  recovery: "Recovery code",
  token: "Access token",
};

/** "Chrome on Windows" from a user agent, or the raw string's start. */
export function browserOf(ua: string): string {
  if (!ua) return "—";
  const b = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\//.test(ua)
      ? "Firefox"
      : /Chrome\//.test(ua)
        ? "Chrome"
        : /Safari\//.test(ua)
          ? "Safari"
          : "";
  const os = /Windows/.test(ua)
    ? "Windows"
    : /Mac OS X|Macintosh/.test(ua)
      ? "macOS"
      : /Android/.test(ua)
        ? "Android"
        : /iPhone|iPad/.test(ua)
          ? "iOS"
          : /Linux/.test(ua)
            ? "Linux"
            : "";
  return b && os ? `${b} on ${os}` : ua.slice(0, 40);
}

/**
 * Sign-in history (PRD 16): every sign-in attempt -- when, how, from where,
 * with what, whether it worked and whether a second factor followed. Owners,
 * administrators and auditors see the workspace's (and one member's, from
 * the Members page link ?user=); everyone else sees their own.
 */
export function SignInHistory({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const workspace = ["owner", "admin", "auditor"].includes(session.role);
  const params = new URLSearchParams(window.location.search);
  const [user, setUser] = useState(params.get("user") ?? "");
  const [result, setResult] = useState("");
  const list = useAsync(
    () =>
      workspace
        ? platformApi.signIns({ user_id: user || undefined, result })
        : platformApi.mySignIns(),
    [workspace, user, result],
    { onUnauthenticated },
  );
  const rows = list.data?.signins ?? [];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Sign-in history"
        description={
          workspace
            ? "Every sign-in to this workspace: when, how, from where, and whether a second factor followed."
            : "Your own sign-ins. If you do not recognise one, change your password and tell your administrator."
        }
      />
      {list.error ? <Notice>{list.error}</Notice> : null}
      {workspace ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {(["", "success", "failure", "locked", "refused"] as const).map(
            (r) => (
              <Button
                key={r || "all"}
                size="sm"
                variant={result === r ? "default" : "outline"}
                onClick={() => setResult(r)}
              >
                {r ? RESULT_LABEL[r] : "All"}
              </Button>
            ),
          )}
          {user ? (
            <Button size="sm" variant="ghost" onClick={() => setUser("")}>
              Show everyone
            </Button>
          ) : null}
        </div>
      ) : null}
      {list.data && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No sign-ins recorded yet.
        </p>
      ) : null}
      {rows.length > 0 ? (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>When</th>
              {workspace ? <th>Who</th> : null}
              <th>Method</th>
              <th>Result</th>
              <th>Second factor</th>
              <th>Address</th>
              <th>Browser</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id} className="border-t">
                <td>{new Date(e.occurred_at).toLocaleString()}</td>
                {workspace ? (
                  <td>
                    {e.user_id ? (
                      <button
                        type="button"
                        className="underline"
                        onClick={() => setUser(e.user_id!)}
                      >
                        {e.email}
                      </button>
                    ) : (
                      e.email || "—"
                    )}
                  </td>
                ) : null}
                <td>{METHOD_LABEL[e.method] ?? e.method}</td>
                <td title={e.reason}>
                  {RESULT_LABEL[e.result]}
                  {e.reason && e.result !== "success" ? ` — ${e.reason}` : ""}
                </td>
                <td>
                  {e.mfa_method
                    ? `Yes (${e.mfa_method})`
                    : e.result === "success"
                      ? "No"
                      : "—"}
                </td>
                <td className="font-mono text-xs">{e.ip || "—"}</td>
                <td>{browserOf(e.user_agent)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </div>
  );
}
