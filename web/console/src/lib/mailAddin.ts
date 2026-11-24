import { request } from "./api";

/**
 * The DSS ONE Outlook add-in: its per-workspace token and the manifest an
 * administrator deploys through the Microsoft 365 admin centre. Mirrors
 * internal/server/api/mail_addin.go.
 */

export interface MailAddinToken {
  id: string;
  /** The first characters of the token, to tell deployed manifests apart. */
  hint: string;
  device_id: string;
  created_by?: string;
  created_at: string;
  last_used_at?: string;
}

export interface MailAddinView {
  token: MailAddinToken | null;
  /** Where the add-in is served from; empty when the server has no -base-url. */
  origin: string;
}

export interface IssuedMailAddinToken {
  token: MailAddinToken;
  /** The token itself, shown once. */
  secret: string;
  /** manifest.xml with this server's address and the token filled in. */
  manifest: string;
}

export const mailAddinApi = {
  get: () => request<MailAddinView>("/api/v1/mail/addin"),
  issue: () =>
    request<IssuedMailAddinToken>("/api/v1/mail/addin/token", {
      method: "POST",
      body: "{}",
    }),
  revoke: () => request<void>("/api/v1/mail/addin/token", { method: "DELETE" }),
};

/** One line on the token's state, for the card. */
export function addinStatus(view: MailAddinView | undefined): string {
  if (!view) return "";
  if (!view.token)
    return "No token issued: the add-in is not checking mail for this workspace.";
  const issued = new Date(view.token.created_at).toLocaleDateString();
  const used = view.token.last_used_at
    ? `last checked a message ${new Date(view.token.last_used_at).toLocaleString()}`
    : "not used yet";
  return `Token dsdlp_mail_${view.token.hint}… issued ${issued}, ${used}.`;
}

/** Hands the manifest to the browser as a file to save. */
export function downloadManifest(xml: string): void {
  const url = URL.createObjectURL(new Blob([xml], { type: "application/xml" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = "dssone-outlook-manifest.xml";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
