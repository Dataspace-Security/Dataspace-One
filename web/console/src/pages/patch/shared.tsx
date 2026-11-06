import type { ReactNode } from "react";
import type { SessionInfo } from "../../lib/api";
import type { PatchTone } from "../../lib/patch";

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
    <span className="badge" data-tone={tone} title={title}>
      <span className="badge-dot" aria-hidden="true" />
      {children}
    </span>
  );
}
