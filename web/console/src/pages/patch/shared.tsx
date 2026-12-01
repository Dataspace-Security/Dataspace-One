import type { ReactNode } from "react";
import type { SessionInfo } from "../../lib/api";
import type { PatchTone } from "../../lib/patch";
import type { BadgeVariant } from "@/components/ui/badge";
import {
  CHIP_TINT,
  StatusChip,
  chipToneClass,
  statusToneOf,
} from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";

/**
 * Maps the app's status tones to a shadcn badge variant. Kept for anything
 * that still imports it; the Patcher pages draw their chips with ToneBadge.
 */
export function badgeToneVariant(tone: string): BadgeVariant {
  switch (tone) {
    case "good":
      return "success";
    case "warning":
    case "warn":
      return "warning";
    case "critical":
    case "serious":
      return "destructive";
    case "info":
      return "secondary";
    case "neutral":
    default:
      return "muted";
  }
}

/** Props every Patcher pillar page takes (App.tsx passes both). */
export interface PatchPageProps {
  session: SessionInfo;
  onUnauthenticated: () => void;
}

/** Same gate as Rollout.tsx and Devices.tsx; the API enforces it again. */
export function isPatchAdmin(session: SessionInfo): boolean {
  return session.role === "owner" || session.role === "admin";
}

/**
 * A status chip: a colour plus the word, never colour alone
 * (DESIGN-SYSTEM §6). `outline` (default) is a workflow state: card
 * background, border and a toned dot. `tint` is a value or severity: the
 * tone's background and text, no dot.
 */
export function ToneBadge({
  tone,
  children,
  title,
  variant = "outline",
}: {
  tone: PatchTone;
  children: ReactNode;
  title?: string;
  variant?: "outline" | "tint";
}) {
  if (variant === "tint") {
    return (
      <span
        data-slot="status-chip"
        data-tone={tone}
        data-variant="tint"
        className={cn(CHIP_TINT, chipToneClass(tone))}
        title={title}
      >
        {children}
      </span>
    );
  }
  return (
    <StatusChip tone={statusToneOf(tone)} title={title}>
      {children}
    </StatusChip>
  );
}

/** A card (DESIGN-SYSTEM §3): 12 px radius, tinted card, soft shadow. */
export const CARD =
  "rounded-lg border border-border bg-card p-4 text-card-foreground shadow-sm";

/** A short number. The input component is full width; a count should not be. */
export const NUM = "h-9 w-24";

/**
 * A list table flush in its card, with the data table's header row (the
 * --head background, 12 px 600 text, no capitals). The legacy table classes
 * stay underneath for their phone card layout and sticky action cell.
 */
export const TABLE_CARD =
  "table-wrap overflow-x-auto rounded-lg border border-border bg-card shadow-sm [&_th]:h-[42px] [&_th]:bg-head [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground min-[900px]:[&_td]:h-[54px]";

/** A card's title (15 px / 600) and its one-line description. */
export function CardHead({
  title,
  description,
  as: Tag = "h3",
}: {
  title: ReactNode;
  description?: ReactNode;
  as?: "h2" | "h3";
}) {
  return (
    <div className="mb-3">
      <Tag className="m-0 text-[15px] font-semibold tracking-tight text-foreground">
        {title}
      </Tag>
      {description ? (
        <p className="mt-0.5 text-[13px] text-foreground-secondary">
          {description}
        </p>
      ) : null}
    </div>
  );
}

/** A tab panel's own heading row: title and description left, actions right. */
export function PanelHead({
  title,
  description,
  actions,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "mb-3 flex flex-wrap items-end justify-between gap-3",
        className,
      )}
    >
      <div className="min-w-0">
        <h2 className="m-0 text-base font-semibold tracking-tight text-foreground">
          {title}
        </h2>
        {description ? (
          <p className="mt-0.5 max-w-3xl text-[13px] text-foreground-secondary">
            {description}
          </p>
        ) : null}
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      ) : null}
    </div>
  );
}
