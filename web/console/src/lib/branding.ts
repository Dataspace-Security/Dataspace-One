import { useEffect, useState } from "react";
import { HEX_COLOR, platformApi, type Branding } from "./platformGaps";

/**
 * The workspace's own branding on the console (PRD 15): its product name
 * and colour in the sidebar, its logo in place of the shield. Read once per
 * page load and shared; saving it on the Branding page updates every reader
 * at once (applyBranding). A workspace that set none sees DSS ONE.
 */

const DEFAULT_NAME = "DSS ONE";
let current: Branding | undefined;
let asked = false;
const listeners = new Set<() => void>();

export function applyBranding(b: Branding): void {
  current = b;
  listeners.forEach((f) => f());
}

/** The name to show: the workspace's, else the product's. */
export function productName(b?: Branding): string {
  return b?.product_name?.trim() || DEFAULT_NAME;
}

/** The colour to use, only when it is #rrggbb. */
export function brandColor(b?: Branding): string | undefined {
  return b?.primary_color && HEX_COLOR.test(b.primary_color)
    ? b.primary_color
    : undefined;
}

export function useBranding(): Branding | undefined {
  const [, bump] = useState(0);
  useEffect(() => {
    const f = () => bump((n) => n + 1);
    listeners.add(f);
    if (!asked) {
      asked = true;
      platformApi
        .branding()
        .then(applyBranding)
        .catch(() => {
          // No branding is the default look, not an error worth showing.
        });
    }
    return () => {
      listeners.delete(f);
    };
  }, []);
  return current;
}

/** Test seam: forget what was read. */
export function resetBrandingForTests(): void {
  current = undefined;
  asked = false;
}
