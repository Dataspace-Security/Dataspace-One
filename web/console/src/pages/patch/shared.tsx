import type { ReactNode } from "react";
import type { SessionInfo } from "../../lib/api";
import type { PatchTone } from "../../lib/patch";
import { Badge, type BadgeVariant } from "@/components/ui/badge";

/**
 * Maps the app's status tones to a shadcn badge variant. Kept in shared so the
 * Patcher pages (and anything else that imports it) share one mapping, and the
 * legacy soft-fill + dot look is preserved by keeping the "badge" class on the
 * element alongside the shadcn one (styles.css still styles `.badge[data-tone]`).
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

/** A status badge: a colour plus the word, never colour alone. */
export function ToneBadge({
  tone,
  children,
  title,
}: {
  tone: PatchTone;
  children: ReactNode;
  title?: string;
}) {
  return (
    <Badge
      variant={badgeToneVariant(tone)}
      className="badge"
      data-tone={tone}
      title={title}
    >
      <span className="badge-dot" aria-hidden="true" />
      {children}
    </Badge>
  );
}
