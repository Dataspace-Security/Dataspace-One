/**
 * Self-serve sign-up rules, as plain functions so they can be tested without
 * a DOM: which mailboxes may own a workspace, how an organisation's name
 * becomes its address, what each step needs before the next, and the copy
 * that depends on those answers. The page (pages/Signup.tsx) renders these;
 * the server (internal/server/api/signup.go) applies the same rules again
 * and is the one that counts.
 */

/** The consumer providers a workspace cannot be owned from: a copy of
 *  personalMailboxDomains in internal/server/api/signup.go. Exact
 *  registrable domains. */
const PERSONAL_MAILBOX_DOMAINS: ReadonlySet<string> = new Set([
  "gmail.com",
  "googlemail.com",
  "ymail.com",
  "rocketmail.com",
  "msn.com",
  "icloud.com",
  "me.com",
  "mac.com",
  "proton.me",
  "protonmail.com",
  "protonmail.ch",
  "pm.me",
  "aol.com",
  "mail.com",
  "zoho.com",
  "fastmail.com",
  "hey.com",
  "tutanota.com",
  "tuta.io",
  "mail.ru",
  "qq.com",
  "163.com",
  "126.com",
  "rediffmail.com",
]);

/** Providers with a mailbox under every country TLD (yahoo.co.in,
 *  yahoo.fr), matched on the registrable domain's first label: a copy of
 *  personalMailboxBrands on the server. */
const PERSONAL_MAILBOX_BRANDS: ReadonlySet<string> = new Set([
  "yahoo",
  "outlook",
  "hotmail",
  "live",
  "gmx",
  "yandex",
]);

/** Country registries' second levels (co.uk, com.au, co.in): a copy of
 *  countrySecondLevels on the server. */
const COUNTRY_SECOND_LEVELS: ReadonlySet<string> = new Set([
  "co",
  "com",
  "net",
  "org",
  "edu",
  "gov",
  "ac",
  "ne",
  "or",
  "go",
]);

/** The part of a host someone could have registered, as the server's
 *  registrableDomain computes it: the last two labels, or three under a
 *  country registry's second level. */
export function registrableDomain(host: string): string {
  const labels = host.trim().toLowerCase().replace(/\.$/, "").split(".");
  const tld = labels[labels.length - 1] ?? "";
  const second = labels[labels.length - 2] ?? "";
  const n =
    labels.length >= 3 && COUNTRY_SECOND_LEVELS.has(second) && tld.length === 2
      ? 3
      : 2;
  return labels.slice(-n).join(".");
}

export const PERSONAL_MAILBOX_MESSAGE =
  "Personal mailboxes can't own a workspace. Use a company domain.";

export function emailDomain(email: string): string | undefined {
  const at = email.indexOf("@");
  if (at < 0) return undefined;
  const domain = email
    .slice(at + 1)
    .trim()
    .toLowerCase();
  return domain || undefined;
}

export function looksLikeEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

export function isPersonalMailbox(email: string): boolean {
  const domain = emailDomain(email);
  if (!domain) return false;
  const registrable = registrableDomain(domain);
  if (PERSONAL_MAILBOX_DOMAINS.has(registrable)) return true;
  return PERSONAL_MAILBOX_BRANDS.has(registrable.split(".")[0] ?? "");
}

/** A work email: well-formed and not at a consumer provider. */
export function isWorkEmail(email: string): boolean {
  return looksLikeEmail(email) && !isPersonalMailbox(email);
}

/** Free text to a workspace address: lower case, runs of anything but
 *  letters and digits collapsed to one hyphen, neither end a hyphen. The
 *  same normalisation the server applies, so "Acme India" is "acme-india"
 *  on both sides. */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

/** What the server accepts: 2-40 characters, a DNS label. */
export function slugValid(slug: string): boolean {
  return /^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$/.test(slug);
}

export const REGIONS = [
  { code: "ap-south-1", name: "India", note: "Mumbai · DPDP-ready" },
  { code: "eu-central-1", name: "European Union", note: "Frankfurt · GDPR" },
  { code: "us-west-2", name: "United States", note: "Oregon" },
] as const;

export type Region = (typeof REGIONS)[number]["code"];

export function regionName(code: string): string {
  return REGIONS.find((r) => r.code === code)?.name ?? code;
}

export type Plan = "starter" | "team" | "enterprise";
export type BillingCycle = "monthly" | "yearly";

export const PLANS: readonly {
  id: Plan;
  name: string;
  monthly: number;
  yearly: number;
  includes: string;
  popular: boolean;
}[] = [
  {
    id: "starter",
    name: "Starter",
    monthly: 60,
    yearly: 50,
    includes:
      "Up to 50 devices. Uploads, USB, clipboard, print. Aadhaar, PAN and 14 more detectors. 30-day retention.",
    popular: false,
  },
  {
    id: "team",
    name: "Team",
    monthly: 110,
    yearly: 92,
    includes:
      "Unlimited devices. Adds AI-prompt channel, EDM datasets, SIEM and ticketing, SSO, 1-year retention.",
    popular: true,
  },
  {
    id: "enterprise",
    name: "Enterprise",
    monthly: 0,
    yearly: 0,
    includes:
      "Everything in Team plus dedicated region, SCIM, audit export, 7-year retention and a signed DPA. Talk to us.",
    popular: false,
  },
];

export function planName(plan: string): string {
  return PLANS.find((p) => p.id === plan)?.name ?? plan;
}

/** "₹60" per device per month, or "Custom" for the plan that has no list
 *  price. The yearly figure is the per-month equivalent, which is how the
 *  board shows "2 months free". */
export function planPrice(plan: Plan, cycle: BillingCycle): string {
  const p = PLANS.find((x) => x.id === plan);
  if (!p) return "";
  const amount = cycle === "yearly" ? p.yearly : p.monthly;
  return amount ? `₹${amount}` : "Custom";
}

export function planUnit(plan: Plan): string {
  const p = PLANS.find((x) => x.id === plan);
  return p && p.monthly ? " / device / month" : "";
}

export const STEP_LABELS = [
  "Create your account",
  "Name your workspace and pick a region",
  "Choose a plan, start the trial",
  "Invite your team",
] as const;

export type Step = 1 | 2 | 3 | 4;

/** Step 1 may continue once there is a name and a work email -- and never
 *  on a deployment that has said it does not offer sign-up (`offered` false).
 *  Without that, the wizard took a name, an email, a workspace name and a
 *  region before reaching the one button that was disabled all along.
 *  `offered` undefined is "not answered yet" and does not block: the server
 *  refuses a sign-up it does not offer whatever this says. */
export function accountStepBlocked(input: {
  name: string;
  email: string;
  offered?: boolean;
}): boolean {
  if (input.offered === false) return true;
  return !(input.name.trim() && isWorkEmail(input.email));
}

export type SlugAvailability = "unknown" | "checking" | "available" | "taken";

/** Step 2 may continue once the organisation is named and its address is
 *  well-formed and known to be free. "Unknown" and "checking" both block:
 *  a workspace is never requested on an address nobody has looked at. */
export function workspaceStepBlocked(input: {
  org: string;
  slug: string;
  availability: SlugAvailability;
}): boolean {
  return !(
    input.org.trim() &&
    slugValid(input.slug) &&
    input.availability === "available"
  );
}

export interface InviteRow {
  email: string;
  role: "analyst" | "admin" | "auditor";
}

export function validInvites(rows: readonly InviteRow[]): InviteRow[] {
  return rows
    .map((r) => ({ ...r, email: r.email.trim() }))
    .filter((r) => looksLikeEmail(r.email));
}

/** Rows grouped for POST /api/v1/invitations, which takes one role per
 *  call; duplicates collapse case-insensitively. */
export function groupInvitesByRole(
  rows: readonly InviteRow[],
): { role: InviteRow["role"]; emails: string[] }[] {
  const byRole = new Map<InviteRow["role"], string[]>();
  const seen = new Set<string>();
  for (const row of validInvites(rows)) {
    const key = row.email.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const list = byRole.get(row.role) ?? [];
    list.push(row.email);
    byRole.set(row.role, list);
  }
  return [...byRole.entries()].map(([role, emails]) => ({ role, emails }));
}

export function inviteSendLabel(count: number): string {
  if (count === 0) return "Skip for now and continue";
  return `Send ${count} invite${count === 1 ? "" : "s"} and continue`;
}

export const TRIAL_DAYS = 14;

/** When a trial started today ends, as the board prints it: "15 Oct 2026". */
export function trialEndLabel(from: Date): string {
  const end = new Date(from.getTime() + TRIAL_DAYS * 24 * 60 * 60 * 1000);
  return end.toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
}
