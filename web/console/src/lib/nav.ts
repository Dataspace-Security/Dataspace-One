import {
  Activity,
  Bell,
  ClipboardCheck,
  ClipboardList,
  CreditCard,
  Code2,
  Database,
  FileCog,
  FingerprintPattern,
  Gauge,
  Gavel,
  Library,
  GitBranch,
  History,
  Laptop,
  LayoutDashboard,
  ListChecks,
  Network,
  Package,
  Radio,
  Rocket,
  Settings as SettingsIcon,
  ShieldAlert,
  Siren,
  Table2,
  Ticket,
  UserCircle,
  UserPlus,
  Users,
  UsersRound,
  type LucideIcon,
  ScanText,
} from "lucide-react";
import type { OnboardingState } from "./api";

/**
 * The navigation model, as data.
 *
 * Three pinned pages sit above every group: the daily path, never folded.
 * Below them, groups that fold. Two stay open by default because they are
 * where most sessions go; the rest start folded and remember what each
 * person does with them (see store/nav.ts). A group that names roles is
 * hidden from everyone else -- an analyst does not see Organization at all,
 * rather than seeing it and being refused inside.
 *
 * Kept out of the component so the rules (who sees what, which group a path
 * belongs to) are plain functions the tests can call without rendering.
 */
/**
 * A product/feature entitlement gate on a nav item or group.
 *
 * `product` is the key the server's account response carries ("dlp" |
 * "patcher"): the item shows only when the tenant holds that product. With
 * `feature`, the item shows only when that product's feature is also on in
 * the tenant's per-product effective set -- the same semantics the plan
 * already used to hide a feature the tenant is not entitled to, now driven
 * off the server's product/feature map rather than the plan alone.
 */
export interface Requires {
  product: string;
  feature?: string;
}

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Match the path exactly rather than as a prefix. Only "/" needs it. */
  end?: boolean;
  /** Hide this item unless the tenant holds the product (and feature). */
  requires?: Requires;
}

export interface NavGroup {
  id: string;
  label: string;
  /** Open unless the person folded it. Folded groups start closed. */
  defaultOpen: boolean;
  /** Roles that see the group. Omitted means everyone. */
  roles?: readonly string[];
  /** Hide the whole group unless the tenant holds the product (and feature). */
  requires?: Requires;
  items: readonly NavItem[];
}

export const PINNED: readonly NavItem[] = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/incidents", label: "Incidents", icon: ShieldAlert },
  { to: "/approvals", label: "Approvals", icon: ClipboardCheck },
];

export const GROUPS: readonly NavGroup[] = [
  {
    id: "fleet",
    label: "Fleet",
    defaultOpen: true,
    items: [
      { to: "/devices", label: "Devices", icon: Laptop },
      { to: "/enrollment", label: "Enrollment", icon: UserPlus },
      { to: "/events", label: "Events", icon: Activity },
      { to: "/inventory", label: "Data at rest", icon: Database },
    ],
  },
  {
    id: "protection",
    label: "Protection",
    defaultOpen: true,
    items: [
      { to: "/policies", label: "Policies", icon: FileCog },
      { to: "/rollout", label: "Rollout", icon: Rocket },
      { to: "/classifiers", label: "Classifiers", icon: Library },
      { to: "/fingerprints", label: "Fingerprints", icon: FingerprintPattern },
      { to: "/detectors", label: "Custom detectors", icon: ScanText },
    ],
  },
  {
    id: "governance",
    label: "Governance",
    defaultOpen: false,
    items: [
      { to: "/compliance", label: "Compliance", icon: ClipboardList },
      { to: "/audit", label: "Audit log", icon: History },
      { to: "/change-approvals", label: "Change approvals", icon: Gavel },
    ],
  },
  {
    id: "integrations",
    label: "Integrations",
    defaultOpen: false,
    items: [
      // DLP paid features: hidden unless the tenant is entitled, the way the
      // plan already hides them. Driven off the server's per-product
      // effective set (account.products.dlp), which is seeded from the plan
      // so a plan-based tenant sees exactly what its plan includes.
      {
        to: "/siem",
        label: "SIEM",
        icon: Radio,
        requires: { product: "dlp", feature: "siem" },
      },
      {
        to: "/ticketing",
        label: "Ticketing",
        icon: Ticket,
        requires: { product: "dlp", feature: "ticketing" },
      },
    ],
  },
  {
    id: "organization",
    label: "Organization",
    defaultOpen: false,
    roles: ["owner", "admin"],
    items: [
      { to: "/members", label: "Members", icon: Users },
      // Fine-grained RBAC: tenant-defined roles and their assignments. The
      // group's owner/admin gate matches the reads; a custom role holding
      // rbac.manage can still reach /roles by its path, the way the routes
      // admit more than the sidebar lists.
      { to: "/roles", label: "Roles", icon: UsersRound },
      { to: "/scim-groups", label: "SCIM groups", icon: Network },
      { to: "/billing", label: "Billing & plan", icon: CreditCard },
      { to: "/settings", label: "Sign-in settings", icon: SettingsIcon },
      { to: "/developers", label: "Developers", icon: Code2 },
      { to: "/welcome", label: "Get started", icon: ListChecks },
      { to: "/usage", label: "Usage", icon: Gauge },
      { to: "/notifications", label: "Notifications", icon: Bell },
    ],
  },
  {
    id: "more",
    label: "More",
    defaultOpen: false,
    items: [
      { to: "/software", label: "Software", icon: Package },
      { to: "/datasets", label: "Datasets", icon: Table2 },
      { to: "/data-flow", label: "Data flow", icon: GitBranch },
      { to: "/my-activity", label: "My activity", icon: UserCircle },
      // Listed for every role: without breakglass.view a caller reads their
      // own grants, and the auditor's read-only view is the reason the page
      // exists for that role at all. The server keeps the split.
      { to: "/break-glass", label: "Break-glass", icon: Siren },
    ],
  },
  {
    // The Patcher pillar. Gated on the whole product: the group, and so all
    // four of its pages, appears only when the tenant holds "patcher" in its
    // per-product entitlement set (the server's account.products map). A
    // DLP-only tenant never sees it.
    id: "patches",
    label: "Patches",
    defaultOpen: false,
    requires: { product: "patcher" },
    items: [
      { to: "/patches/needed", label: "Needed", icon: ListChecks },
      { to: "/patches/catalog", label: "Catalog", icon: Package },
      { to: "/patches/approve", label: "Approve", icon: ClipboardCheck },
      { to: "/patches/deploy", label: "Deploy", icon: Rocket },
    ],
  },
];

/** The groups a role may see, in sidebar order. */
export function groupsFor(role: string): NavGroup[] {
  return GROUPS.filter((g) => !g.roles || g.roles.includes(role));
}

/** What the sidebar knows beyond the role, for items that come and go. */
export interface NavContext {
  /** The first-run checklist, once the Shell has asked for it. */
  onboarding?: Pick<OnboardingState, "complete" | "dismissed">;
  /**
   * The tenant's per-product effective feature set, from the server's
   * account response (account.products). The product/feature gate reads it:
   * undefined means the Shell has not yet loaded the account, in which case a
   * gated item stays hidden until the server has said the tenant holds it --
   * a tenant that does not hold Patcher never sees the pillar flash in.
   */
  products?: Record<string, Record<string, boolean>>;
}

/**
 * Whether the tenant satisfies a `requires` gate. The product must be present
 * in the account's product map (a product it purchased); when a feature is
 * named too, that feature must be on in the product's effective set. Absent
 * product data (the account has not loaded, or the tenant holds nothing)
 * fails the gate, so a gated item is hidden rather than shown and then pulled.
 */
export function holdsRequirement(
  req: Requires | undefined,
  ctx: NavContext,
): boolean {
  if (!req) return true;
  const product = ctx.products?.[req.product];
  if (!product) return false;
  if (req.feature === undefined) return true;
  return product[req.feature] === true;
}

/**
 * Whether a group shows at all: its `requires` gate must hold. Role filtering
 * stays in groupsFor; this is the orthogonal product/feature gate, applied by
 * the sidebar after the role filter.
 */
export function showsGroup(group: NavGroup, ctx: NavContext): boolean {
  if (!holdsRequirement(group.requires, ctx)) return false;
  // A group with nothing left in it is not a group. Integrations holds only
  // SIEM and Ticketing, both of which a Starter plan does not include, so every
  // workspace that signs up on the default plan got an "Integrations" heading
  // that opened onto nothing ("Integration option not opening", DSSONE-4).
  // `Get started` leaving a settled workspace's group empty is the same case.
  return visibleItems(group, ctx).length > 0;
}

/**
 * Whether `item` belongs in the navigation right now. Every page is
 * permanent except "Get started", which is a first-run aid: it leaves once
 * the tenant is set up or this person said "not now", and it is absent
 * until the server has said which -- a settled workspace never sees it
 * appear and vanish on every load. The page stays reachable by its path.
 */
export function showsItem(item: NavItem, ctx: NavContext): boolean {
  // A product/feature gate hides the item for a tenant that has not purchased
  // the product or is not entitled to the feature -- the way the plan already
  // hides a feature it does not include.
  if (!holdsRequirement(item.requires, ctx)) return false;
  if (item.to !== "/welcome") return true;
  const o = ctx.onboarding;
  return !!o && !o.complete && !o.dismissed;
}

/** `group`'s items that `showsItem` keeps, in order. */
export function visibleItems(
  group: Pick<NavGroup, "items">,
  ctx: NavContext,
): NavItem[] {
  return group.items.filter((it) => showsItem(it, ctx));
}

/** Whether `path` is the page `item` links to. Prefix match, so a detail
 *  route under a section still lights its section; "/" is exact because
 *  every path starts with it. */
export function matches(item: NavItem, path: string): boolean {
  if (item.end || item.to === "/") return path === item.to;
  return path === item.to || path.startsWith(item.to + "/");
}

/** The id of the group holding `path`, or undefined for pinned pages and
 *  anything the sidebar does not list. */
export function groupOf(path: string): string | undefined {
  return GROUPS.find((g) => g.items.some((it) => matches(it, path)))?.id;
}

/**
 * Whether a group shows its items right now.
 *
 * The person's own fold wins over the default, and the current page wins
 * over both: a group you are inside is never collapsed around you, whatever
 * you did to it last week.
 */
export function isGroupOpen(
  group: NavGroup,
  folded: Readonly<Record<string, boolean>>,
  currentPath: string,
): boolean {
  if (groupOf(currentPath) === group.id) return true;
  const chosen = folded[group.id];
  return chosen === undefined ? group.defaultOpen : !chosen;
}

/** Pages that are reached by path or from a corner of the shell, not listed
 *  in the sidebar, and what to call them. */
const UNLISTED_TITLES: Readonly<Record<string, string>> = {
  "/notifications": "Notifications",
  "/workspaces": "Workspaces",
  "/signup": "Create a workspace",
  "/status": "Status",
};

/**
 * The browser tab's title for `path`: "Incidents · DSS ONE".
 *
 * Every page had the same title, so a window holding several tabs, a history
 * list and a screen reader announcing a route change could not tell them
 * apart. The page name is the sidebar's own label for it; the dashboard is
 * just the product name.
 */
export function pageTitle(path: string): string {
  const brand = "DSS ONE";
  if (path === "/" || path === "") return brand;
  const items = [...PINNED, ...GROUPS.flatMap((g) => g.items)];
  const hit = items.find((it) => it.to !== "/" && matches(it, path));
  const name =
    hit?.label ??
    Object.entries(UNLISTED_TITLES).find(
      ([to]) => path === to || path.startsWith(to + "/"),
    )?.[1];
  return name ? `${name} · ${brand}` : brand;
}
