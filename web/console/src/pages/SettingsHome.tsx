import { useEffect, useMemo, useRef, useState } from "react";
import { shortcutHint } from "../lib/palette";
import { Link } from "react-router-dom";
import {
  BellRing,
  Building2,
  ChevronRight,
  Code,
  Crown,
  Gavel,
  Globe,
  Headset,
  KeyRound,
  LifeBuoy,
  Lock,
  LogOut,
  Mail,
  Network,
  Layers,
  Radio,
  Receipt,
  Search,
  ShieldHalf,
  ShieldUser,
  SlidersHorizontal,
  Ticket,
  UserCircle,
  Users,
  Zap,
} from "lucide-react";
import { api, type LegalHold, type SessionInfo } from "../lib/api";
import { planName } from "../lib/billing";
import { mailAddinApi, type MailAddinView } from "../lib/mailAddin";
import { addinDeployment } from "../lib/api-p9";
import {
  supportAccessApi,
  supportStatus,
  type SupportAccessState,
} from "../lib/supportAccess";
import { identityApi } from "../lib/identity";
import {
  groupsFor,
  itemState,
  NOTIFICATION_SETTINGS,
  SETTINGS_GROUPS,
  type NavContext,
  type NavItem,
} from "../lib/nav";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
} from "@/components/ui/sheet";
import { CorporateDomainsCard } from "../components/CorporateDomains";
import { WindowsDomainsCard } from "../components/WindowsDomains";
import { OutlookAddinCard } from "../components/OutlookAddinCard";

/**
 * Settings, as one page: every setting under its heading, one click from
 * here and two from anywhere.
 *
 * What a role is not listed is not shown; what the plan does not include is
 * shown greyed with the plan that has it. Sign out stays here because a
 * phone's top bar has no room for it. The stat band reads four live facts
 * (plan, sign-in, add-in, legal hold) from the server; a fact the caller's
 * role cannot read is omitted, and a failed read degrades its column to "—"
 * with the reason while the tiles keep working.
 */

type SettingsRole = SessionInfo["role"];

/** One tile: a link to a route, or a right-hand sheet holding an inline card. */
interface TileDef {
  key: string;
  title: string;
  description: string;
  to?: string;
  sheet?: "domains" | "outlook";
  icon: React.ComponentType<{ size?: number; strokeWidth?: number }>;
  tone?: IconTileTone;
  /** Locked tiles carry the plan that includes them. */
  lockedText?: string;
  /** A chip reflecting a live fact, only once its source has loaded. */
  chip?: { tone: StatusTone; text: string };
  /** While the chip's source is loading, a 40 px skeleton stands in for it. */
  chipLoading?: boolean;
}

/**
 * The tile's page-local extras, keyed by the nav item's `to`: the heading
 * and description are the nav's own (a new settings page shows up on the
 * grid from nav.ts alone); the overlay only adds icon, tone, a link that
 * is not the item's own page (the Notifications tile opens the
 * preferences, not the inbox), a live chip, and the sheet toggle.
 */
interface TileOverlay {
  title?: string;
  description?: string;
  tone?: IconTileTone;
  icon?: TileDef["icon"];
  href?: string;
  chip?:
    | { tone: StatusTone; text: string }
    | ((f: Facts) => { tone: StatusTone; text: string } | undefined);
  chipLoading?: boolean | ((f: Facts) => boolean);
  sheet?: "domains" | "outlook";
}

/** The live facts a tile chip or the stat band reports. */
interface Facts {
  addin: MailAddinView | undefined;
  addinLoading: boolean;
  support: SupportAccessState | undefined;
  supportLoading: boolean;
  hold: LegalHold | null | undefined;
  holdLoading: boolean;
}

const TILE_OVERLAYS: Record<string, TileOverlay> = {
  "/billing": {
    title: "Billing & plan",
    description: "Plan, invoices and payment method",
    tone: "emerald",
    icon: Receipt,
  },
  "/usage": {
    title: "Usage",
    description: "Devices, events and quotas against your limits",
    tone: "violet",
    icon: DonutIcon,
  },
  "/settings/sign-in": {
    title: "Sign-in & SSO",
    description: "Identity provider, SAML, your own two-step, sessions",
    tone: "indigo",
    icon: KeyRound,
  },
  "/settings/security": {
    description:
      "Require SSO, two-step policy, tamper protection, uninstall codes, risky capabilities",
    tone: "rose",
    icon: ShieldHalf,
  },
  "/break-glass": {
    description: "Time-boxed emergency access",
    tone: "orange",
    icon: LifeBuoy,
  },
  "/settings/risk-scoring": {
    description: "Working hours and privileged users the score weighs",
    tone: "violet",
    icon: SlidersHorizontal,
  },
  "/members": {
    title: "Members",
    description: "Who can sign in and what they may do",
    tone: "indigo",
    icon: Users,
  },
  "/roles": {
    title: "Roles",
    description: "Built-in and custom roles",
    tone: "violet",
    icon: ShieldUser,
  },
  "/scim-groups": {
    description: "Users and groups from your directory",
    tone: "emerald",
    icon: Network,
  },
  "/siem": {
    description: "Splunk, Sentinel or syslog",
    tone: "sky",
    icon: Radio,
  },
  "/ticketing": {
    description: "ServiceNow, Jira or a webhook",
    tone: "indigo",
    icon: Ticket,
  },
  "/playbooks": {
    description: "When an incident matches: notify, ticket, tag",
    tone: "orange",
    icon: Zap,
  },
  "/workflows": {
    description:
      "Schedules and events: conditions, then actions with a risk level",
    tone: "orange",
    icon: Zap,
  },
  "/notifications": {
    title: "Notification settings",
    description: "Email, Slack, Teams and PagerDuty",
    tone: "rose",
    icon: BellRing,
    // Where the tile's link goes when it is not the nav item's own page
    // (the tile opens the preferences, not the inbox).
    href: NOTIFICATION_SETTINGS.to,
  },
  "/developers": {
    description: "API keys and webhooks",
    tone: "violet",
    icon: Code,
  },
  "/settings/retention": {
    // The merged tile (two cards of one page): the live hold's state
    // chips it, and it links to the page, never a dead #legal-hold anchor.
    tone: "rose",
    icon: Gavel,
    chip: (f) =>
      f.hold === undefined
        ? undefined
        : f.hold
          ? { tone: "danger", text: "On" }
          : { tone: "neutral", text: "Off" },
    chipLoading: (f) => f.hold === undefined && f.holdLoading,
  },
  "/settings/policy-context": {
    description:
      "Business hours, corporate network and sites for policy conditions",
    tone: "indigo",
    icon: Network,
  },
  "/settings/classification": {
    description: "Label by writer, inheritance, review and label history",
    tone: "violet",
    icon: Layers,
  },
  "/settings/employee-notice": {
    // The one home for the employee-facing settings (the notice text and
    // the privacy toggles it sits beside); the Settings home sheet that
    // used to hold them is gone, so the tile is a link, not a toggle.
    tone: "violet",
    icon: MaskIcon,
  },
};

/** The tiles that live on no nav item of each, keyed by the heading they
 *  sit under: the sheets (Email domains, Outlook add-in) and Vendor support
 *  access, which is offered only while the sign-in page is. */
interface ExtraTile {
  heading: string;
  make: (f: Facts, items: readonly NavItem[]) => TileDef | null;
}
const EXTRA_TILES: readonly ExtraTile[] = [
  {
    // The workspace's own card: no nav item stands for it (the mockup's
    // "Organisation" slot), so it is drawn here, once.
    heading: "People & sign-in",
    make: () => ({
      key: "workspaces",
      title: "Workspaces",
      description: "Name and test-data label; switch to, or create, another",
      to: "/workspaces",
      icon: Building2,
      tone: "indigo" as const,
    }),
  },
  {
    heading: "People & sign-in",
    make: () => ({
      key: "domains-sheet",
      title: "Email domains",
      description: "Which accounts count as corporate",
      sheet: "domains" as const,
      icon: Globe,
      tone: "sky" as const,
    }),
  },
  {
    heading: "People & sign-in",
    make: (f, items) =>
      items.some((it) => it.to === "/settings/sign-in")
        ? {
            key: "vendor-support",
            title: "Vendor support access",
            description: "Off until you grant it",
            to: "/settings/sign-in",
            icon: Headset,
            tone: "sky" as const,
            chip:
              f.support === undefined
                ? undefined
                : f.support.active
                  ? { tone: "success", text: supportStatus(f.support) }
                  : { tone: "neutral", text: "Off" },
            chipLoading: f.support === undefined && f.supportLoading,
          }
        : null,
  },
  {
    heading: "Integrations",
    make: (f) => ({
      key: "outlook-sheet",
      title: "Outlook add-in",
      description: "Check mail as it is sent",
      sheet: "outlook" as const,
      icon: Mail,
      tone: "indigo" as const,
      // GC13: deployed = the add-in has checked mail with the
      // current token lately, not merely that a token exists.
      chip:
        f.addin === undefined
          ? undefined
          : addinDeployment(f.addin.token).state === "deployed"
            ? { tone: "success", text: addinDeployment(f.addin.token).chip }
            : { tone: "neutral", text: addinDeployment(f.addin.token).chip },
      chipLoading: f.addin === undefined && f.addinLoading,
    }),
  },
];

/** Search words that mean a tile's own wording, after norm(). */
const SEARCH_ALIASES: Record<string, string> = {
  mfa: "two step",
  "2fa": "two step",
  "two factor": "two step",
  "multi factor": "two step",
  authenticator: "two step",
  totp: "two step",
  otp: "two step",
  passkey: "two step",
};
export function SettingsHome({
  session,
  nav,
  onSignOut,
}: {
  session: SessionInfo;
  nav: NavContext;
  onSignOut: () => void;
}) {
  const role = session.role as SettingsRole;
  const isOwner = role === "owner";
  const canEdit = role === "owner" || role === "admin";

  // The four stat-band facts, each read fault-tolerantly so one failure
  // degrades its own column and never blanks the page or the tiles below.
  const plan = useAsync(() => api.billing().catch(() => undefined), []);
  // /api/v1/security/identity admits owners and admins only, so the SSO tile
  // is offered to no one but them.
  const sso = useAsync(
    () =>
      canEdit
        ? identityApi.securityIdentity().catch(() => undefined)
        : Promise.resolve(undefined),
    [canEdit],
  );
  const addin = useAsync(() => mailAddinApi.get().catch(() => undefined), []);
  const hold = useAsync(() => api.legalHold().catch(() => undefined), []);
  const support = useAsync(
    () => supportAccessApi.get().catch(() => undefined),
    [],
  );

  const groups = useMemo(() => {
    // The nav's own matrix (roles + plan gates), re-grouped for the page:
    // every settings item of nav.ts lands under its group's heading, in the
    // order SETTINGS_GROUPS declares; the sidebar and the section tabs keep
    // their own grouping.
    const settings = groupsFor(role).find((s) => s.id === "settings");
    const items = (settings?.items ?? []).filter(
      (it) => itemState(it, nav) !== "hidden",
    );
    const facts: Facts = {
      addin: addin.data,
      addinLoading: addin.loading,
      support: support.data,
      supportLoading: support.loading,
      hold: hold.data,
      holdLoading: hold.loading,
    };
    const overlayTile = (it: NavItem): TileDef | null => {
      const ov = TILE_OVERLAYS[it.to];
      if (!ov) return null;
      const st = itemState(it, nav);
      const chip = typeof ov.chip === "function" ? ov.chip(facts) : ov.chip;
      const chipLoading =
        typeof ov.chipLoading === "function"
          ? ov.chipLoading(facts)
          : ov.chipLoading;
      return {
        key: ov.href ?? it.to,
        title: ov.title ?? it.label,
        description: ov.description ?? it.hint ?? "",
        to: st === "locked" ? undefined : (ov.href ?? it.to),
        icon: ov.icon ?? it.icon,
        tone: ov.tone,
        lockedText: st === "locked" ? it.locked : undefined,
        chip,
        chipLoading,
        sheet: ov.sheet,
      };
    };
    return SETTINGS_GROUPS.map((heading) => ({
      heading,
      tiles: [
        ...items
          .filter((it) => it.group === heading)
          .map((it) => {
            const ov = TILE_OVERLAYS[it.to];
            return ov ? overlayTile(it) : null;
          })
          .filter((t): t is TileDef => !!t),
        ...EXTRA_TILES.map((x) =>
          x.heading === heading ? x.make(facts, items) : null,
        ).filter((t): t is TileDef => !!t),
      ],
    }));
  }, [
    role,
    nav,
    addin.data,
    addin.loading,
    support.data,
    support.loading,
    hold.data,
    hold.loading,
  ]);

  // The "You" group, which the mockup omits but must stay (it is also where
  // sign-out lives on phones).
  const youTiles: TileDef[] = [
    {
      key: "my-activity",
      title: "My activity",
      description: "What this console recorded about your own actions",
      to: "/my-activity",
      icon: UserCircle,
      tone: "indigo",
    },
    // Workspaces lives under the Members & roles heading (the mockup's
    // Organisation slot), so it is not repeated here.
  ];

  const [query, setQuery] = useState("");
  const [sheet, setSheet] = useState<"domains" | "outlook" | undefined>();
  // The tile that opened the sheet gets focus back when it closes. The sheet
  // is opened by state, not by a Radix trigger, so Radix can't do it itself.
  const opener = useRef<HTMLElement | null>(null);
  const openSheet = (k: "domains" | "outlook") => {
    opener.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    setSheet(k);
  };

  // "Find a setting": `/` reaches the field (as on the mockup); it filters the
  // tiles and hides empty groups, nothing else.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/") return;
      const t = e.target as HTMLElement | null;
      if (
        t &&
        (t.tagName === "INPUT" ||
          t.tagName === "TEXTAREA" ||
          t.isContentEditable)
      )
        return;
      e.preventDefault();
      document.querySelector<HTMLInputElement>("#settings-search")?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  // Hyphens and spaces read alike and a lone "2" reads "two", so "2-step"
  // finds the tile that says "two-step".
  const norm = (s: string) =>
    s
      .toLowerCase()
      .replace(/[-\s]+/g, " ")
      .replace(/\b2\b/g, "two");
  const q = norm(query.trim());
  // What people type for the second factor: each also finds "two-step"
  // (Govern/Admin live test).
  const alias = SEARCH_ALIASES[q];
  const match = (t: TileDef) =>
    !q ||
    [q, ...(alias ? [alias] : [])].some(
      (w) => norm(t.title).includes(w) || norm(t.description).includes(w),
    );

  const shown = groups
    .map((g) => ({ ...g, tiles: g.tiles.filter(match) }))
    .filter((g) => g.tiles.length > 0);
  const shownYou = youTiles.filter(match);
  const nothing = shown.length === 0 && shownYou.length === 0;

  const cells: StatCell[] = [];
  if (role !== "analyst") {
    cells.push({
      key: "plan",
      icon: <Crown size={20} />,
      tileTone: "c6",
      valueLabel: plan.data ? planName(plan.data.plan, plan.data.plans) : "—",
      label: plan.data
        ? `plan · ${plan.data.seats.used} of ${plan.data.seats.limit} devices`
        : "plan",
      hint: plan.data
        ? `Your plan is ${planName(plan.data.plan, plan.data.plans)}, with ${plan.data.seats.used} of ${plan.data.seats.limit} device seats in use.`
        : "Couldn't load plan and seats from the billing read.",
      countUp: false,
    });
  }
  if (canEdit) {
    cells.push({
      key: "sso",
      icon: <KeyRound size={20} />,
      tileTone: sso.data && sso.data.sso_required ? "ok" : "warn",
      valueLabel: sso.data ? "SSO" : "—",
      label: sso.data
        ? sso.data.sso_required
          ? "required"
          : "not required yet"
        : "sign-in SSO",
      hint: sso.data
        ? sso.data.sso_required
          ? "Members must sign in through the identity provider; the emailed code is refused for them. Set under Security controls, Sign-in security."
          : "Members can still sign in with a code emailed to them; turning Require SSO on, under Security controls, Sign-in security, refuses the emailed code."
        : "Couldn't load sign-in settings on this deployment.",
      countUp: false,
    });
  }
  const deployment = addin.data ? addinDeployment(addin.data.token) : undefined;
  cells.push({
    key: "outlook",
    icon: <Mail size={20} />,
    tileTone: deployment ? deployment.tone : "warn",
    valueLabel: addin.data ? "Outlook" : "—",
    label: deployment ? deployment.label : "outlook add-in",
    hint: deployment
      ? deployment.hint
      : "Couldn't load the Outlook add-in state.",
    countUp: false,
  });
  // The read resolves to null when there is no hold and to undefined when it
  // failed (the catch above): a failed read is "—", never a reassuring "Off".
  const holdUnknown = hold.data === undefined && !hold.loading;
  cells.push({
    key: "hold",
    icon: <Gavel size={20} />,
    tileTone: hold.data ? "warn" : "neutral",
    valueLabel: holdUnknown || hold.loading ? "—" : "Legal hold",
    label:
      holdUnknown || hold.loading
        ? "legal hold"
        : hold.data
          ? `on since ${new Date(hold.data.held_at).toLocaleDateString()}`
          : "off",
    hint: holdUnknown
      ? "Couldn't load the legal hold state; Data retention shows it."
      : hold.data
        ? "Deletion is frozen for this workspace until an owner releases the hold; the start is in the audit log."
        : "No legal hold: retention and data requests run normally.",
    countUp: false,
  });
  const statLoading =
    (role !== "analyst" && plan.loading && !plan.data) ||
    (canEdit && sso.loading && !sso.data) ||
    (addin.loading && !addin.data) ||
    (hold.loading && !hold.data);

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Your workspace: who can sign in, what it connects to, and how changes are checked."
        actions={
          <div className="relative w-full md:w-auto">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute left-[10px] top-1/2 size-[13px] -translate-y-1/2 text-foreground-secondary"
            />
            <input
              id="settings-search"
              type="search"
              aria-label="Find a setting"
              placeholder="Find a setting"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-[34px] w-full rounded-[8px] border border-input bg-card pl-[29px] pr-2.5 text-[13px] text-foreground outline-none transition-colors placeholder:text-foreground-secondary focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/50 md:w-[260px]"
            />
          </div>
        }
      />

      <div className="mt-[18px]">
        <StatBand cells={cells} loading={statLoading} />
      </div>

      {nothing ? (
        <div className="mt-6">
          <EmptyState
            title={`No setting matches “${query.trim()}”.`}
            hint={`Try ${shortcutHint(navigator.platform)} to search devices and incidents too.`}
          />
        </div>
      ) : (
        <>
          {shown.map((g) => (
            <SettingsGroup
              key={g.heading}
              heading={g.heading}
              tiles={g.tiles}
              isOwner={isOwner}
              onOpenSheet={openSheet}
            />
          ))}
          <SettingsGroup
            heading="You"
            tiles={shownYou}
            isOwner={isOwner}
            onOpenSheet={openSheet}
            signOut={q ? undefined : { email: session.email, onSignOut }}
          />
        </>
      )}

      <Sheet
        open={sheet !== undefined}
        onOpenChange={(o) => {
          if (!o) setSheet(undefined);
        }}
      >
        <SheetContent
          className="flex w-full flex-col gap-0 overflow-y-auto p-0 sm:w-[440px] sm:max-w-[440px]"
          onCloseAutoFocus={(e) => {
            const el = opener.current;
            if (el && el.isConnected) {
              e.preventDefault();
              el.focus();
            }
          }}
        >
          {sheet === "domains" ? (
            <SheetShell
              tone="sky"
              icon={<Globe size={20} />}
              title="Email domains"
              subtitle="Which accounts count as corporate, and which Windows domains are your people."
            >
              <CorporateDomainsCard canEdit={canEdit} />
              <WindowsDomainsCard canEdit={canEdit} />
            </SheetShell>
          ) : sheet === "outlook" ? (
            <SheetShell
              tone="indigo"
              icon={<Mail size={20} />}
              title="Outlook add-in"
              subtitle="Check mail against the email policies as it is sent."
            >
              <OutlookAddinCard canEdit={canEdit} />
            </SheetShell>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

/** The mockup's Tabler glyphs lucide has no match for, drawn the same way
 *  (24 px box, 2 px stroke): a mask (a square with a circle cut in it) and
 *  a donut chart. */
function MaskIcon({
  size = 24,
  strokeWidth = 2,
}: {
  size?: number;
  strokeWidth?: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M4 6a2 2 0 0 1 2 -2h12a2 2 0 0 1 2 2v12a2 2 0 0 1 -2 2h-12a2 2 0 0 1 -2 -2z" />
      <path d="M8 12a4 4 0 1 0 8 0a4 4 0 1 0 -8 0" />
    </svg>
  );
}

function DonutIcon({
  size = 24,
  strokeWidth = 2,
}: {
  size?: number;
  strokeWidth?: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M10 3.2a9 9 0 1 0 10.8 10.8a1 1 0 0 0 -1 -1h-3.8a4.1 4.1 0 1 1 -5 -5v-4a.9 .9 0 0 0 -1 -.8" />
      <path d="M15 3.5a9 9 0 0 1 5.5 5.5h-4.5a9 9 0 0 0 -1 -1v-4.5" />
    </svg>
  );
}

function SettingsGroup({
  heading,
  tiles,
  isOwner,
  onOpenSheet,
  signOut,
}: {
  heading: string;
  tiles: TileDef[];
  isOwner: boolean;
  onOpenSheet: (k: "domains" | "outlook") => void;
  signOut?: { email: string; onSignOut: () => void };
}) {
  if (tiles.length === 0 && !signOut) return null;
  return (
    <section className="mt-5 [&+section]:mt-6" aria-label={heading}>
      <h2 className="mb-2.5 text-[13px] font-semibold text-foreground-secondary">
        {heading}
      </h2>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
        {tiles.map((t) => (
          <SettingTile
            key={t.key}
            tile={t}
            isOwner={isOwner}
            onOpenSheet={onOpenSheet}
          />
        ))}
        {signOut ? (
          <button
            type="button"
            aria-label={`Sign out (${signOut.email})`}
            onClick={signOut.onSignOut}
            className="flex min-h-[84px] items-start gap-3 rounded-[12px] border border-border bg-card p-5 text-left shadow-sm transition-all hover:-translate-y-px hover:border-ring/40 focus-visible:outline-2 focus-visible:outline-ring"
          >
            <IconTile tone="orange">
              <LogOut size={20} />
            </IconTile>
            <span className="min-w-0 flex-1">
              <span className="block text-sm leading-[21px] font-semibold text-foreground">
                Sign out
              </span>
              <span className="block truncate text-[13px] leading-[1.5] text-foreground-secondary">
                {signOut.email}
              </span>
            </span>
          </button>
        ) : null}
      </div>
    </section>
  );
}

function SheetShell({
  tone,
  icon,
  title,
  subtitle,
  children,
}: {
  tone: IconTileTone;
  icon: React.ReactNode;
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  return (
    <>
      <SheetHeader className="border-b border-border px-5 py-4">
        <SheetTitle>
          <div className="flex items-center gap-2">
            <IconTile tone={tone}>{icon}</IconTile>
            {title}
          </div>
        </SheetTitle>
        <SheetDescription>{subtitle}</SheetDescription>
      </SheetHeader>
      <div className="p-5">{children}</div>
    </>
  );
}

function SettingTile({
  tile,
  isOwner,
  onOpenSheet,
}: {
  tile: TileDef;
  isOwner: boolean;
  onOpenSheet: (k: "domains" | "outlook") => void;
}) {
  const Icon = tile.icon;
  const cls = `group flex min-h-[84px] items-start gap-3 rounded-[12px] border p-5 text-left shadow-sm transition-all focus-visible:outline-2 focus-visible:outline-ring ${
    tile.lockedText
      ? "border-dashed border-border bg-muted/40 opacity-70"
      : "border-border bg-card hover:-translate-y-px hover:border-ring/40"
  }`;

  const inner = (
    <>
      <IconTile tone={tile.tone ?? "indigo"}>
        {tile.lockedText ? <Lock size={20} /> : <Icon size={20} />}
      </IconTile>
      <span className="min-w-0 flex-1">
        <span
          className={`block text-sm leading-[21px] font-semibold ${
            tile.lockedText ? "text-muted-foreground" : "text-foreground"
          }`}
        >
          {tile.title}
        </span>
        <span className="block text-[13px] leading-[1.5] text-foreground-secondary">
          {tile.description}
        </span>
        {tile.chip ? (
          tile.chip.tone === "neutral" ? (
            <span className="mt-1.5 inline-flex h-[18px] items-center rounded-[6px] border border-tone-neutral-fg/22 bg-tone-neutral-bg px-2 text-[12px] font-medium text-tone-neutral-fg">
              {tile.chip.text}
            </span>
          ) : (
            <StatusChip
              tone={tile.chip.tone}
              variant="tint"
              className="mt-1.5 h-[18px]"
            >
              {tile.chip.text}
            </StatusChip>
          )
        ) : tile.chipLoading ? (
          <span
            aria-hidden="true"
            className="mt-1.5 block h-[18px] w-[40px] animate-pulse rounded bg-muted"
          />
        ) : null}
        {tile.lockedText ? (
          <span className="mt-1.5 block text-[12.5px] text-muted-foreground">
            <StatusChip tone="neutral">{tile.lockedText}</StatusChip>
            {isOwner ? (
              <>
                {" "}
                <Link
                  to="/billing"
                  className="font-semibold text-link underline-offset-2 hover:underline"
                >
                  See plans
                </Link>
              </>
            ) : null}
          </span>
        ) : null}
      </span>
      {tile.lockedText ? null : (
        <ChevronRight
          aria-hidden="true"
          className="size-3.5 shrink-0 text-muted-foreground"
        />
      )}
    </>
  );

  const sheet = tile.sheet;
  if (sheet) {
    return (
      <button
        type="button"
        aria-label={`${tile.title}: ${tile.description}`}
        aria-haspopup="dialog"
        onClick={() => onOpenSheet(sheet)}
        className={cls}
      >
        {inner}
      </button>
    );
  }
  if (tile.lockedText) {
    return (
      <span
        aria-disabled="true"
        aria-label={`${tile.title}: ${tile.description}. ${tile.lockedText}.`}
        className={cls}
      >
        {inner}
      </span>
    );
  }
  // The tile's own text already says its title and description, so it needs
  // no tooltip of its own; the aria-label keeps it announced.
  return (
    <Link
      to={tile.to ?? "/"}
      className={cls}
      aria-label={`${tile.title}: ${tile.description}`}
    >
      {inner}
    </Link>
  );
}
