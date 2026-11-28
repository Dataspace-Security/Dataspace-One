import { Apple, Grid2x2, SquareTerminal } from "lucide-react";
import type { OsId } from "../lib/agentInstall";

/**
 * The outline icon for a system, for an OS IconTile (theme §6): window panes
 * for Windows, the apple for macOS, a terminal for Linux. Decorative; the
 * system's name is always written beside it.
 */
export function OsMark({ os }: { os: OsId }) {
  if (os === "windows") return <Grid2x2 aria-hidden="true" />;
  if (os === "macos") return <Apple aria-hidden="true" />;
  return <SquareTerminal aria-hidden="true" />;
}
