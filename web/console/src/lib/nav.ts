import {
  Activity,
  Bell,
  Boxes,
  ClipboardCheck,
  ClipboardList,
  CreditCard,
  Code2,
  Database,
  FileCog,
  FingerprintPattern,
  Gauge,
  GitBranch,
  History,
  Laptop,
  LayoutDashboard,
  ListChecks,
  Package,
  Radio,
  Rocket,
  Settings as SettingsIcon,
  ShieldAlert,
  Table2,
  Ticket,
  UserCircle,
  UserPlus,
  Users,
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
export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** Match the path exactly rather than as a prefix. Only "/" needs it. */
  end?: boolean;
}

export interface NavGroup {
  id: string;
  label: string;
  /** Open unless the person folded it. Folded groups start closed. */
  defaultOpen: boolean;
  /** Roles that see the group. Omitted means everyone. */
  roles?: readonly string[];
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
      { to: "/bundles", label: "Bundles", icon: Boxes },
      { to: "/rollout", label: "Rollout", icon: Rocket },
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
    ],
  },
  {
    id: "integrations",
    label: "Integrations",
    defaultOpen: false,
    items: [
      { to: "/siem", label: "SIEM", icon: Radio },
      { to: "/ticketing", label: "Ticketing", icon: Ticket },
    ],
  },
  {
    id: "organization",
    label: "Organization",
    defaultOpen: false,
    roles: ["owner", "admin"],
    items: [
      { to: "/members", label: "Members", icon: Users },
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
}

/**
 * Whether `item` belongs in the navigation right now. Every page is
 * permanent except "Get started", which is a first-run aid: it leaves once
 * the tenant is set up or this person said "not now", and it is absent
 * until the server has said which -- a settled workspace never sees it
 * appear and vanish on every load. The page stays reachable by its path.
 */
export function showsItem(item: NavItem, ctx: NavContext): boolean {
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
