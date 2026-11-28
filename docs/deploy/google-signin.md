# Shared "Sign in with Google"

One Google OAuth client for the whole deployment. When it is configured, the
console's sign-in page shows **Continue with Google** to everyone, beside the
work-email sign-in and each workspace's own SSO.

It only signs people in to accounts that already exist:

- Google must report the address as verified (`email_verified=true`). The
  token's issuer, audience, nonce and expiry are all checked, and the flow
  uses PKCE.
- The address is matched, ignoring case, to **active human members**. It
  never matches service accounts, removed members or suspended members, and
  it never creates a user or a workspace.
- A workspace takes part only after an owner or admin turns on
  **Settings › Sign-in & SSO › Allow Sign in with Google**. It is off by
  default. Changing it needs step-up and is audited as
  `signin.google_allowed`.
- If a workspace has **SSO required** set, the shared button is refused for
  it, unless that workspace's own OIDC provider is Google. In that case the
  workspace's allowed domains still apply.
- If the address belongs to several workspaces that allow it, the person
  picks one. If it belongs to none, the page shows a neutral message that
  doesn't say whether an account exists anywhere.
- The member keeps their own role. A Google sign-in doesn't count as a
  second factor: a workspace that requires MFA, and every step-up, still asks
  for the member's authenticator app or passkey. Sessions record
  `auth_method=google`, and each sign-in writes an `auth.signin` audit row
  with `method: google`.

## Configuration

| Setting | Where | Notes |
| --- | --- | --- |
| `DLP_GOOGLE_CLIENT_ID` | environment, or `-google-client-id` | Public. Google puts it in every sign-in URL. |
| `DLP_GOOGLE_CLIENT_SECRET` | environment, **or** `DLP_GOOGLE_CLIENT_SECRET_FILE` (path to a file holding it) | Secret. There is no flag for it, because flags show in `ps`. Set only one of the two. |
| `-base-url` | flag | Already needed for SSO. The redirect URI is built from it. |
| `DLP_CA_KEK` | environment | Already needed for SSO. It seals the short-lived sign-in cookies. |

If the client id or the secret is missing, the feature is off. The sign-in
page shows no button, and `/api/v1/auth/google/*` answers 404. The workspace
switch can still be read, and it says the feature isn't set up on this
deployment.

`-google-issuer-for-testing` exists **only** for end-to-end tests against a
local fake provider. Leave it at its default (`https://accounts.google.com`)
everywhere else. The server logs a warning whenever it is changed.

## Google Cloud console steps

1. Open **Google Cloud console › APIs & Services** in the project that
   should own the sign-in.
2. Set up the **OAuth consent screen**:
   - User type: **External**. Members of many companies sign in, not only
     your own Google Workspace.
   - App name: `DSS ONE`. Also set the support email and your privacy
     policy and terms URLs.
   - Scopes: `openid`, `email`, `profile` only.
   - Publish the app. While it is in testing, only listed test users can
     sign in.
3. Go to **Credentials › Create credentials › OAuth client ID**:
   - Application type: **Web application**.
   - Authorised redirect URI: `<base-url>/api/v1/auth/google/callback`.
     This must match exactly, for example
     `https://one.example.com/api/v1/auth/google/callback`.
   - No JavaScript origins are needed. The browser never talks to Google's
     APIs directly.
4. Copy the client ID and client secret into your secret store, and give
   them to the server as `DLP_GOOGLE_CLIENT_ID` and
   `DLP_GOOGLE_CLIENT_SECRET` (or `DLP_GOOGLE_CLIENT_SECRET_FILE`). Never
   commit them.
5. Restart the server. It logs
   `sign in with google available redirect_uri=...`. Check that the URI it
   logs matches the one you registered.
6. In each workspace that wants the button, an owner or admin turns on
   **Allow Sign in with Google**.

To rotate the secret, add a new secret to the OAuth client in Google, update
`DLP_GOOGLE_CLIENT_SECRET`, restart, then delete the old secret in Google.
