import * as React from "react";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";

/**
 * One-sentence truthful tooltip (the console tooltip rule): every new or
 * not-obvious control names its consequence. The text must describe what
 * will actually happen — never promise behaviour the code doesn't have.
 *
 *   <InfoTooltip text="Asks the server for incidents again; nothing else changes.">
 *     {retryButton}
 *   </InfoTooltip>
 *
 * It uses the shared ui/tooltip (the KeepChildState trigger wrapper, so a
 * Switch or Tab child keeps its own `data-state`), and carries its own
 * provider like ui/hint does, so it renders identically in a page and in
 * a test without the app-level TooltipProvider. The tooltip shows on hover
 * and on keyboard focus (Radix), so the hint is never mouse-only.
 */
export function InfoTooltip({
  text,
  children,
}: {
  text: string;
  children: React.ReactElement;
}) {
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>{children}</TooltipTrigger>
        <TooltipContent className="max-w-64 font-normal">{text}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
