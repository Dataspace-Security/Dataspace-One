"use client";

import * as React from "react";
import { cn } from "cn";
import { Slot, Tooltip as TooltipPrimitive } from "radix-ui";

function TooltipProvider({
  delayDuration = 0,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Provider>) {
  return (
    <TooltipPrimitive.Provider
      data-slot="tooltip-provider"
      delayDuration={delayDuration}
      {...props}
    />
  );
}

function Tooltip({
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Root>) {
  return <TooltipPrimitive.Root data-slot="tooltip" {...props} />;
}

/**
 * With `asChild`, radix stamps the tooltip's own `data-state` ("closed",
 * "delayed-open") onto the child, and a Switch or a Tab that spreads its
 * props last loses its own `data-state` ("checked", "active") -- and with it
 * every style keyed on that state. Here the child keeps its state (and its
 * own `data-slot`); the tooltip's state goes on `data-tooltip-state`.
 */
const KeepChildState = React.forwardRef<
  HTMLElement,
  React.HTMLAttributes<HTMLElement> & { "data-state"?: string }
>(function KeepChildState({ "data-state": tooltipState, ...props }, ref) {
  return <Slot.Root ref={ref} data-tooltip-state={tooltipState} {...props} />;
});

function TooltipTrigger({
  asChild,
  children,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Trigger>) {
  if (!asChild) {
    return (
      <TooltipPrimitive.Trigger data-slot="tooltip-trigger" {...props}>
        {children}
      </TooltipPrimitive.Trigger>
    );
  }
  return (
    <TooltipPrimitive.Trigger asChild {...props}>
      <KeepChildState>{children}</KeepChildState>
    </TooltipPrimitive.Trigger>
  );
}

function TooltipContent({
  className,
  sideOffset = 0,
  children,
  ...props
}: React.ComponentProps<typeof TooltipPrimitive.Content>) {
  return (
    <TooltipPrimitive.Portal>
      <TooltipPrimitive.Content
        data-slot="tooltip-content"
        sideOffset={sideOffset}
        className={cn(
          "z-50 w-fit origin-(--radix-tooltip-content-transform-origin) animate-in rounded-md bg-foreground px-3 py-1.5 text-xs text-balance text-background fade-in-0 zoom-in-95 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95",
          className,
        )}
        {...props}
      >
        {children}
        <TooltipPrimitive.Arrow className="z-50 size-2.5 translate-y-[calc(-50%_-_2px)] rotate-45 rounded-[2px] bg-foreground fill-foreground" />
      </TooltipPrimitive.Content>
    </TooltipPrimitive.Portal>
  );
}

export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider };
