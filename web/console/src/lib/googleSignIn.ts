import { ApiError, request } from "./api";

/**
 * The shared "Sign in with Google" (internal/server/api/google_signin.go):
 * one Google client for the whole deployment, configured by the platform
 * operator, which each workspace opts in to. It signs people in to accounts
 * that already exist; it never creates one.
 */

/** GET /api/v1/auth/google/setting: mirrors googleSettingResponse. */
export interface GoogleSignInSetting {
  /** The workspace's switch. */
  allowed: boolean;
  /** This deployment has the platform Google client at all. */
  configured: boolean;
  /** The workspace requires its own single sign-on. */
  sso_required: boolean;
  /** The workspace's own OIDC provider, when it has one. */
  own_provider?: "google" | "microsoft" | "okta" | "generic";
  /** A member can actually sign in with the shared button today. */
  effective: boolean;
  updated_at?: string;
}

export interface GoogleWorkspaceChoice {
  slug: string;
  name: string;
}

export const googleSignInApi = {
  /** True when the platform feature is configured: the probe answers
   *  {enabled: false} when it is not (an older server answered 404). */
  available: async (): Promise<boolean> => {
    try {
      const r = await request<{ enabled?: boolean }>("/api/v1/auth/google");
      return r?.enabled !== false;
    } catch {
      // 404 is "not configured"; anything else (offline, an older server)
      // shows no button rather than one that cannot work.
      return false;
    }
  },
  choices: () =>
    request<{ email: string; workspaces: GoogleWorkspaceChoice[] }>(
      "/api/v1/auth/google/choices",
    ),
  choose: (tenant: string) =>
    request<{ redirect_to: string }>("/api/v1/auth/google/choose", {
      method: "POST",
      body: JSON.stringify({ tenant }),
    }),
  setting: () => request<GoogleSignInSetting>("/api/v1/auth/google/setting"),
  putSetting: (allowed: boolean) =>
    request<GoogleSignInSetting>("/api/v1/auth/google/setting", {
      method: "PUT",
      body: JSON.stringify({ allowed }),
    }),
};

/** Where the shared button sends the browser. */
export function googleStartURL(redirectTo: string): string {
  return `/api/v1/auth/google/start?redirect_to=${encodeURIComponent(redirectTo)}`;
}

/** The switch's tooltip: one true sentence. */
export const GOOGLE_SWITCH_TOOLTIP =
  "Lets members whose Google account uses the same verified email as their DSS ONE account sign in with the shared Continue with Google button; it never creates accounts or changes roles.";

/**
 * The note under the switch, or undefined when there is nothing to add.
 * Each one says exactly why the switch does, or does not, let anyone in.
 */
export function googleSettingNote(s: GoogleSignInSetting): string | undefined {
  if (!s.configured)
    return s.allowed
      ? "Sign in with Google isn't set up on this deployment, so the button isn't shown and this switch has no effect until the platform operator configures it."
      : "Sign in with Google isn't set up on this deployment, so the switch can't be turned on until the platform operator configures it.";
  if (s.allowed && s.sso_required && s.own_provider !== "google")
    return "This workspace requires its own single sign-on, so the shared Google button is refused for its members. It works under SSO-required only when the workspace's own OIDC provider is Google.";
  if (s.allowed && s.sso_required && s.own_provider === "google")
    return "SSO is required, and your own OIDC provider is Google, so the shared button is allowed; your provider's allowed email domains still apply.";
  return undefined;
}

/** The message for a chooser call that failed. */
export function googleChoiceError(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  return err instanceof Error
    ? err.message
    : "Sign-in with Google could not be completed.";
}
