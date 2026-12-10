# Help and support: signing in and creating a workspace

Who this is for: someone opening the console for the first time, and the person supporting them.
It describes console release **2026.12.1** (2026-12-02). A build older than that still shows
organisation, workspace address, data region and plan on the create form. The API underneath
did not change: it still requires those four values, and the page now sends them.

The engineering detail lives in
[14-self-serve-sign-up](../features/14-self-serve-sign-up.md),
[identity, access and administration](../features/10-identity-access-administration.md),
[shared Sign in with Google](../deploy/google-signin.md) and the
[sign-in runbook](../runbooks/sign-in-broken.md). This page is the one to hand to a person.

## What the card shows

The sign-in page asks the server what this deployment can actually complete
(`GET /api/v1/auth/methods` and `GET /api/v1/auth/google`) and draws only those doors.
A button that is missing is off, not hidden behind another click.

| Door | When it is on the page | What it does |
| --- | --- | --- |
| Work email, then a 6-digit code | The server has an SMTP relay (`email_otp: true`). This is the primary card. | Signs in an account that already exists. It does not create one. The code lasts 10 minutes, is single-use, and five wrong tries spend it. |
| Continue with Google | The process has both `DLP_GOOGLE_CLIENT_ID` and `DLP_GOOGLE_CLIENT_SECRET` (`GET /api/v1/auth/google` is `{enabled: true}`), and the workspace has allowed it. | Signs in an existing member whose Google account uses the same verified email. It never creates a user or a workspace, and it does not change their role. |
| The workspace's own single sign-on | That workspace has OIDC or SAML configured, and the email's domain is a verified domain of the workspace, or the person typed the workspace name. | Sends the browser to that workspace's own Google Workspace, Microsoft Entra ID, Okta, or SAML provider. |
| Directory (LDAP / Active Directory) | The workspace's owner has set up directory sign-in under Settings › Sign-in & SSO (`auth/methods` reports it). | Your directory user name (UPN, sAMAccountName or email, as the workspace chose) and directory password, checked against the workspace's own LDAPS server. The workspace's MFA rule still applies. |
| Email and password | **More options**, and only on a private single-workspace install (`local_auth: true`). The hosted multi-workspace service does not offer it. | The local password for that one install. |
| Access token | **More options**, and only while the process was started with `-dev-principal`. | A development stand-in. It is not a customer sign-in. |
| Passkey | **More options**, when this deployment has WebAuthn and the browser supports it. | The passkey is the whole sign-in. |
| Owner recovery | **More options**. Useful after a workspace has saved a recovery code (an SSO save, or Security controls). | A short break-glass session for an owner when the identity provider is down. |

Creating a workspace is the link under the card, **Create a workspace**, and only when the
server was started with `-signup`. A private single-workspace install has no such link.

## Sign in

1. Open the console and type the work email.
2. Press **Continue**.
3. If that email's domain is a verified domain of one workspace, the page already knows
   where to send you: the workspace's own provider when it has one, otherwise the 6-digit
   code.
4. If the domain is not verified, the page says it could not match the domain and asks for
   the workspace name (the slug, such as `acme-india`, not only the display name).
5. Enter the code from the email. It expires in 10 minutes.

The sentence "a sign-in code is on its way" is the same whether or not that address has an
account. A missing inbox does not tell you the account is absent. See
[The code never arrives](#the-code-never-arrives).

## Continue with Google

The button is a property of the deployment, not a tab on the card.

- Both the client id and the client secret have to be set. Either one missing leaves the
  feature off, and the probe answers `{enabled: false}`. There is no flag for the secret.
- An owner or admin turns the workspace's own switch on under **Settings › Sign-in & SSO**.
  It is off until they do.
- A workspace that requires its own single sign-on refuses the shared button, unless that
  workspace's own provider is Google.
- An address in more than one workspace that allows the button is asked to pick one.

Details and the exact environment variables are in
[docs/deploy/google-signin.md](../deploy/google-signin.md).

## Create a workspace

The form is two fields.

1. **Your name.**
2. **Work email.** A personal mailbox (Gmail, Outlook, Yahoo, iCloud, Proton, and the same
   brands on country domains) is refused. Use the company domain.
3. **Email me a code.**

The page fills in the rest, because the server still requires them before it will email
the code:

| What the server stores | What the page sends |
| --- | --- |
| Organisation name | The company label of the email domain. `samiran@acme.in` becomes Acme. |
| Workspace address | That name as an address (`acme`). If it is taken, the server's free suggestion (`acme-hq`, `acme-2`, and so on). |
| Data region | India (`ap-south-1`). |
| Plan | Team, as a trial. The trial lasts 15 days (`store.TrialLength`). The workspace's plan stays `trial`; Team is `pending_plan`. |
| Billing cycle | Monthly. |

The line under the fields says this: a 15-day Team trial in India. After sign-in:

- **Rename the workspace** under Workspaces. An owner can change the display name. The
  address chosen above is the one the workspace keeps.
- **Change the plan** under Billing. Choosing the plan the trial was started for converts
  the trial.
- **Another region** is a second workspace, created from Workspaces after you are signed
  in. The first workspace's events stay in India. Creating that second workspace asks for
  the region, which is the point of doing it there rather than on this form.

Then:

1. The code step. Enter the 6-digit code. That is the moment the workspace, the owner and
   the session are created, in one transaction. Five wrong codes spend the sign-up. The
   code cannot create a second workspace.
2. Invite teammates. Optional. The same people can be invited later from Members.
3. The welcome guide (`/welcome`).

## The code never arrives

The page still says the code is on its way. That is deliberate: the request answers
"sent" so the response cannot be used to learn whether an account exists.

Support confirms delivery in the server log, not in the page copy.

| Log line | Meaning |
| --- | --- |
| `one-time sign-in code emailed` or the sign-up equivalent | The relay accepted it. Look in spam and quarantine. |
| `could not send a one-time code` | The relay refused it. Nothing was sent. Read `err`. |
| `one-time code requested for an address with no account or open invitation` | Sign-in only. There is no user and no open invite. The page still says the code is coming. |
| `sign-up needs email configured` (HTTP 503) | This process has no relay. `-smtp-host` or `-smtp-from` is unset. |

A local Mailpit that offers STARTTLS with a certificate this process does not trust fails
with `mailer: starttls: tls: failed to verify certificate: x509: certificate signed by
unknown authority`. The same relay serves sign-in codes and sign-up codes, so both flows
stop at the code step. The relay has to present a certificate the server trusts, or
STARTTLS has to be offered with a CA the mailer is configured to use. The server refuses
to send a sign-in code in clear when the relay does not offer STARTTLS.

## The page could not match the email domain

**Continue** looks up the workspace by the domain only, never by the person's own part of
the address. A domain that has not been verified on the workspace is not a match, even
when people with that address already have accounts. The page then asks for the workspace
name.

Verifying the domain is step 1 of the welcome guide: publish the DNS TXT record, then
press Verify. Until that succeeds, every sign-in of that domain asks for the workspace
name.

## Which build a person is looking at

The dev server (port 5173 while `npm run dev` is running) shows the source, including this
shorter form. The API's own console (the `console-dir` it was started with, usually
`web/console/dist`) shows the last `npm run build`. A dist built before 2026.12.1 still
has **Data region** and **Plan** on the create form. Rebuild the console and point the
API at that `dist` before treating a screenshot of port 8080 as this release.
