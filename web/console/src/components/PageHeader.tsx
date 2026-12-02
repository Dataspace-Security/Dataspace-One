import * as React from "react";
import { MoreHorizontal } from "lucide-react";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/**
 * The compact page header (DESIGN-SYSTEM §8.1): h1 24 px/600 on a 36 px
 * line (20 px below 640) with a one-line 14 px description 2 px under it,
 * actions on the right, centred on the title block; optional tabs above.
 * A stat band right after it sits 18 px below (the CSS rule on
 * [data-slot=page-header] in styles.css). Below 768 the actions wrap to a full-width row; below 640 the
 * secondary actions (`foldActions`) move into a "More actions" ⋯ menu,
 * which is the only place they render there.
 */
export function PageHeader({
  title,
  description,
  actions,
  foldActions,
  foldActionsLabel = "More actions",
  foldMenuItems,
  tabs,
  className,
}: {
  title: React.ReactNode;
  description?: React.ReactNode;
  /** Primary actions, always visible. */
  actions?: React.ReactNode;
  /** Secondary actions: inline at ≥ 640, in the ⋯ menu below. */
  foldActions?: React.ReactNode;
  foldActionsLabel?: string;
  /** The ⋯ menu's own items below 640, in place of `foldActions`: for
   *  secondary actions that include a menu of their own, so the fold is one
   *  menu level, not a menu inside a menu. */
  foldMenuItems?: React.ReactNode;
  /** Page tabs that sit above the header (DESIGN-SYSTEM §5, §8.1). */
  tabs?: React.ReactNode;
  className?: string;
}) {
  const fold = useMediaQuery("(max-width: 639.98px)");
  const foldable = foldActions != null;
  return (
    <header
      data-slot="page-header"
      className={cn("flex flex-col gap-3", className)}
    >
      {tabs ? <div className="page-tabs-slot">{tabs}</div> : null}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between md:gap-4">
        <div className="min-w-0">
          <h1 className="text-[20px] leading-[1.5] font-semibold tracking-[-0.02em] text-foreground sm:text-[24px]">
            {title}
          </h1>
          {description ? (
            <p className="mt-0.5 text-sm leading-[21px] text-foreground-secondary">
              {description}
            </p>
          ) : null}
        </div>
        {/* The actions keep to one line and never shrink; a long
            description wraps instead (md and up). */}
        <div className="flex flex-wrap items-center gap-2 md:flex-none md:flex-nowrap">
          {actions}
          {/* The responsive rule: one element, two placements. */}
          {foldable && fold ? (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={foldActionsLabel}
                >
                  <MoreHorizontal aria-hidden="true" />
                  {foldActionsLabel}
                </Button>
              </DropdownMenuTrigger>
              {/* Kept 8 px off the screen's edge. */}
              <DropdownMenuContent
                align="end"
                collisionPadding={8}
                className="w-56"
              >
                <DropdownMenuLabel>{foldActionsLabel}</DropdownMenuLabel>
                {foldMenuItems ?? foldActions}
              </DropdownMenuContent>
            </DropdownMenu>
          ) : foldable ? (
            <span className="flex flex-wrap items-center gap-2">
              {foldActions}
            </span>
          ) : null}
        </div>
      </div>
    </header>
  );
}
