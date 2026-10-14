/**
 * The Custom detectors page's rules, kept out of the component so each has a
 * test that does not render. The server validates everything again by
 * building the detector with the engine (internal/server/api/
 * custom_detectors.go); these only shape what the form sends.
 */

/** The id policies use for a custom detector, as the server builds it. */
export const CUSTOM_PREFIX = "custom_";

/** A suggested slug from a display name: "Project Falcon (deal)" →
 *  "project_falcon_deal". Must start with a letter, at most 41 characters. */
export function slugFromName(name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^[^a-z]+/, "")
    .replace(/_+$/, "")
    .slice(0, 41)
    .replace(/_+$/, "");
  return slug.length >= 2 ? slug : "";
}

/** Keywords from the form's box: one per line, or comma-separated on a line;
 *  blanks and repeats dropped, order kept. */
export function parseKeywords(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    for (const part of line.split(",")) {
      const k = part.trim();
      const key = k.toLowerCase();
      if (k && !seen.has(key)) {
        seen.add(key);
        out.push(k);
      }
    }
  }
  return out;
}

export interface CustomDetectorForm {
  name: string;
  slug: string;
  mode: "keywords" | "pattern";
  keywords: string;
  pattern: string;
  context: string;
  requireContext: boolean;
  label: "" | "CONFIDENTIAL" | "RESTRICTED";
}

/** The request body for the form: only the half of keywords/pattern the
 *  admin chose is sent, so switching modes never saves both. */
export function requestFor(form: CustomDetectorForm) {
  return {
    slug: form.slug.trim(),
    name: form.name.trim(),
    keywords: form.mode === "keywords" ? parseKeywords(form.keywords) : [],
    pattern: form.mode === "pattern" ? form.pattern.trim() : "",
    context: parseKeywords(form.context),
    require_context: form.requireContext,
    label: form.label,
  };
}

/** What a "try it" result says. */
export function tryResultText(matches: number, label: string): string {
  if (matches === 0) return "No matches in the sample.";
  const n = `${matches} match${matches === 1 ? "" : "es"}`;
  return label === "INTERNAL" || label === "PUBLIC"
    ? `${n}.`
    : `${n} · the sample would be labelled ${label}.`;
}
