import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** shadcn's `cn`: merge class names, de-duplicating conflicting utilities so
 *  a caller's class wins over a component's default. The `@/` alias resolves to
 *  this directory (tsconfig + vite). */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
