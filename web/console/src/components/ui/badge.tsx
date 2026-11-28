import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";
import {
  CHIP_BASE,
  STATUS_TONE_CLASS,
  chipToneClass,
} from "@/components/ui/status-chip";

// Every badge is a chip (theme §2): 20 px, radius 6, a soft tone fill. No
// variant is a solid accent fill any more -- a solid fill hid the dot and
// made "Disabled" read as on. The shadcn names map onto the status tones.
const badgeVariants = cva(CHIP_BASE, {
  variants: {
    variant: {
      default: STATUS_TONE_CLASS.info,
      info: STATUS_TONE_CLASS.info,
      destructive: STATUS_TONE_CLASS.danger,
      danger: STATUS_TONE_CLASS.danger,
      success: STATUS_TONE_CLASS.success,
      warning: STATUS_TONE_CLASS.warning,
      secondary: STATUS_TONE_CLASS.neutral,
      muted: STATUS_TONE_CLASS.neutral,
      neutral: STATUS_TONE_CLASS.neutral,
      accent: STATUS_TONE_CLASS.info,
      outline: "border border-border bg-transparent text-foreground",
    },
  },
});

export type BadgeVariant = NonNullable<
  VariantProps<typeof badgeVariants>["variant"]
>;

/**
 * A chip. Pass `variant`, or -- as the legacy pages do -- a `data-tone`
 * ("good", "warning", "critical", "info", "neutral", or a severity name),
 * which picks the matching §2 tone. With neither, it is neutral.
 */
function Badge({
  className,
  variant,
  ...props
}: React.ComponentProps<"span"> &
  VariantProps<typeof badgeVariants> & { "data-tone"?: string }) {
  const tone = props["data-tone"];
  const toneClass =
    variant == null ? chipToneClass(tone ?? "neutral") : undefined;
  return (
    <span
      data-slot="badge"
      className={cn(badgeVariants({ variant }), toneClass, className)}
      {...props}
    />
  );
}

export { Badge, badgeVariants };
