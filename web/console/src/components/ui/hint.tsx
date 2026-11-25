import * as React from "react";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";

/**
 * The console tooltip rule in one wrapper: a one-sentence shadcn Tooltip on
 * a control, shown on hover and on keyboard focus (a native `title` is
 * neither reliable on focus nor read the same way). Its own provider, so a
 * component using it renders the same in the app and in a test.
 *
 * The child must take a ref and focus: a button, or a `tabIndex={0}` span
 * around something that cannot (a disabled button takes no pointer events).
 */
export function Hint({
  text,
  side,
  children,
}: {
  text: React.ReactNode;
  side?: "top" | "right" | "bottom" | "left";
  children: React.ReactElement;
}) {
  return (
    <TooltipProvider delayDuration={200}>
      <Tooltip>
        <TooltipTrigger asChild>{children}</TooltipTrigger>
        <TooltipContent side={side} className="max-w-xs">
          {text}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
