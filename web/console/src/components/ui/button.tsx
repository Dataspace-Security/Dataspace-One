import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "cn"
import { Slot } from "radix-ui"

/**
 * `intent` (DESIGN-SYSTEM §4): the button's purpose, coloured by what it does,
 * not by its icon. Medium tints, 1 px border, 600-weight text; on hover each
 * intent deepens its own tint (index.css --color-intent-*-hover), so the
 * purpose colour holds instead of turning to the outline's teal accent. When intent is anything but "primary" its fill/border/text
 * override the variant's (the intent classes are appended last, so twMerge
 * keeps them). "ghost" and "link" variants are unaffected by intent. A
 * purpose-less secondary button is `intent="neutral"` (the default teal
 * family).
 *
 * Never infer the intent from the icon the way the static mockup CSS does;
 * the caller says it.
 */
export type ButtonIntent =
  | "primary"
  | "neutral"
  | "approve"
  | "export"
  | "refresh"
  | "share"
  | "configure"
  | "help"
  | "remote"
  | "undo"
  | "danger"

const buttonVariantClasses = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md text-sm font-medium whitespace-nowrap transition-all outline-none focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default:
          "border border-transparent bg-gradient-to-b from-primary to-primary-hover dark:from-primary-hover dark:to-primary text-primary-foreground",
        // The final "do it" button inside a confirm dialog: the DESIGN-SYSTEM
        // §4 Danger tint (red fill, red border, dark red 600 text), as the
        // mockups' dialog footers draw it, with its own deeper red on hover.
        destructive:
          "border border-intent-danger-border bg-intent-danger text-intent-danger-foreground font-semibold hover:bg-intent-danger-hover focus-visible:ring-destructive/40",
        // Danger outline: the button that opens that confirm.
        "destructive-outline":
          "border border-destructive-border bg-card text-destructive-text hover:bg-tone-danger-bg focus-visible:ring-destructive/40",
        outline:
          "border border-input bg-card text-foreground shadow-xs hover:bg-accent hover:text-accent-foreground",
        secondary:
          "border border-input bg-secondary text-secondary-foreground hover:bg-accent",
        ghost: "hover:bg-accent hover:text-accent-foreground",
        link: "text-link underline-offset-4 hover:underline",
      },
      size: {
        // The mockup's buttons: 36 px with 14 px sides; small ones 30 px,
        // 10 px sides, 13 px text and a 14 px icon.
        default: "h-9 px-[14px] py-2",
        xs: "h-6 gap-1 px-2 text-xs has-[>svg]:px-1.5 [&_svg:not([class*='size-'])]:size-3",
        sm: "h-[30px] gap-2 px-2.5 text-[13px] [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-10 px-6 has-[>svg]:px-4",
        icon: "size-9",
        "icon-xs": "size-6 [&_svg:not([class*='size-'])]:size-3",
        "icon-sm": "size-8",
        "icon-lg": "size-10",
      },
      intent: {
        // Unset: the primary gradient (or, for an intent-less secondary, the
        // default teal family = "neutral").
        primary: "",
        neutral:
          "bg-intent-neutral bg-none border border-intent-neutral-border text-intent-neutral-foreground font-semibold hover:bg-intent-neutral-hover hover:text-intent-neutral-foreground",
        approve:
          "bg-intent-approve bg-none border border-intent-approve-border text-intent-approve-foreground font-semibold hover:bg-intent-approve-hover hover:text-intent-approve-foreground",
        export:
          "bg-intent-export bg-none border border-intent-export-border text-intent-export-foreground font-semibold hover:bg-intent-export-hover hover:text-intent-export-foreground",
        refresh:
          "bg-intent-refresh bg-none border border-intent-refresh-border text-intent-refresh-foreground font-semibold hover:bg-intent-refresh-hover hover:text-intent-refresh-foreground",
        share:
          "bg-intent-share bg-none border border-intent-share-border text-intent-share-foreground font-semibold hover:bg-intent-share-hover hover:text-intent-share-foreground",
        configure:
          "bg-intent-configure bg-none border border-intent-configure-border text-intent-configure-foreground font-semibold hover:bg-intent-configure-hover hover:text-intent-configure-foreground",
        help:
          "bg-intent-help bg-none border border-intent-help-border text-intent-help-foreground font-semibold hover:bg-intent-help-hover hover:text-intent-help-foreground",
        remote:
          "bg-intent-remote bg-none border border-intent-remote-border text-intent-remote-foreground font-semibold hover:bg-intent-remote-hover hover:text-intent-remote-foreground",
        undo:
          "bg-intent-undo bg-none border border-intent-undo-border text-intent-undo-foreground font-semibold hover:bg-intent-undo-hover hover:text-intent-undo-foreground",
        danger:
          "bg-intent-danger bg-none border border-intent-danger-border text-intent-danger-foreground font-semibold hover:bg-intent-danger-hover hover:text-intent-danger-foreground",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
      intent: "primary",
    },
  }
)

/**
 * The class string for a button variant and size, merged the way <Button>
 * merges it. cva alone concatenates, so a size that restates a base class
 * (rounded-md, gap) left both in the string, and a raw buttonVariants() call
 * differed from the same <Button> in class order and in which gap won. One
 * merge here means both spellings draw, and count as, one style.
 */
function buttonVariants(
  props?: Parameters<typeof buttonVariantClasses>[0],
): string {
  return cn(buttonVariantClasses(props))
}

function Button({
  className,
  variant = "default",
  size = "default",
  intent = "primary",
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariantClasses> & {
    asChild?: boolean
    /** The purpose colour (DESIGN-SYSTEM §4); never inferred from the icon. */
    intent?: ButtonIntent
  }) {
  const Comp = asChild ? Slot.Root : "button"

  // ghost and link are quiet by design (DESIGN-SYSTEM §4): they take no
  // intent fill/border, so an intent set on them is a no-op.
  const effectiveIntent =
    variant === "ghost" || variant === "link" ? "primary" : intent;

  return (
    <Comp
      data-slot="button"
      data-variant={variant}
      data-size={size}
      data-intent={effectiveIntent === "primary" ? undefined : effectiveIntent}
      className={cn(
        buttonVariants({ variant, size, intent: effectiveIntent, className }),
      )}
      {...props}
    />
  )
}

export { Button, buttonVariants }
