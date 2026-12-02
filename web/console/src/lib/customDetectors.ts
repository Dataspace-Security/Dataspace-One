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
  label: "" | "CONFIDENTIAL" | "RESTRICTED" | "HIGHLY_RESTRICTED";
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

/** The engine's test-data words (internal/detection/engine.go
 *  negativeContext), matched on whole words as it does. */
const TEST_DATA_WORDS = [
  "sample",
  "example",
  "test",
  "dummy",
  "fake",
  "placeholder",
  "specimen",
  "lorem ipsum",
  "do not use",
  "fixture",
  "mock",
];

/** The first test-data word in a sample, if any. */
export function testDataWord(sample: string): string | undefined {
  const lower = sample.toLowerCase();
  return TEST_DATA_WORDS.find((w) =>
    new RegExp(`(^|[^a-z0-9])${w.replace(/ /g, "\\s+")}([^a-z0-9]|$)`).test(
      lower,
    ),
  );
}

/** Where the detector's own values occur in the sample, by its keywords
 *  (whole words, case-insensitive) or its pattern; [] when the pattern is
 *  not one this browser can read. */
function valueOffsets(
  sample: string,
  req?: { keywords: string[]; pattern: string },
): number[] {
  if (!req) return [];
  const out: number[] = [];
  const lower = sample.toLowerCase();
  for (const k of req.keywords) {
    const w = k.trim().toLowerCase();
    if (!w) continue;
    const re = new RegExp(
      `(^|[^a-z0-9])(${w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})(?=[^a-z0-9]|$)`,
      "g",
    );
    for (let m = re.exec(lower); m; m = re.exec(lower))
      out.push(m.index + (m[1] ?? "").length);
  }
  if (req.pattern) {
    try {
      const re = new RegExp(req.pattern, "g");
      for (let m = re.exec(sample); m; m = re.exec(sample)) {
        out.push(m.index);
        if (m[0] === "") re.lastIndex++;
      }
    } catch {
      // An RE2 construct the browser does not read: say nothing about it.
    }
  }
  return out;
}

/** The test-data word that explains a no-match, if one does: a word like
 *  "test" within 50 characters of a value the detector would otherwise have
 *  matched (the engine's negativeContext window). Without such a value the
 *  word explains nothing, and is not blamed (Protect live test N3). */
export function blamedTestWord(
  sample: string,
  req?: { keywords: string[]; pattern: string },
): string | undefined {
  const lower = sample.toLowerCase();
  const values = valueOffsets(sample, req);
  if (values.length === 0) return undefined;
  for (const w of TEST_DATA_WORDS) {
    const re = new RegExp(
      `(^|[^a-z0-9])(${w.replace(/ /g, "\\s+")})(?=[^a-z0-9]|$)`,
      "g",
    );
    for (let m = re.exec(lower); m; m = re.exec(lower)) {
      const at = m.index + (m[1] ?? "").length;
      if (values.some((v) => Math.abs(v - at) <= 50)) return w;
    }
  }
  return undefined;
}

/** What a "try it" result says. With no match, and a test-data word near a
 *  value the detector would otherwise have matched, it says why: the engine
 *  skips values near such words, as devices do, while the Data types tester
 *  ignores that rule. req is the detector as tried (requestFor). */
export function tryResultText(
  matches: number,
  label: string,
  sample = "",
  req?: { keywords: string[]; pattern: string },
): string {
  if (matches === 0) {
    const word = blamedTestWord(sample, req);
    return word
      ? `No matches in the sample. It contains “${word}”, and values within 50 characters of a word like that count as test data and are skipped, as on devices.`
      : "No matches in the sample.";
  }
  const n = `${matches} match${matches === 1 ? "" : "es"}`;
  return label === "INTERNAL" || label === "PUBLIC"
    ? `${n}.`
    : `${n} · the sample would be labelled ${label}.`;
}

/** The per-detector device line: "Rejected on N devices: <reason>". */
export function rejectionText(r: { devices: number; reason: string }): string {
  const n = `${r.devices} device${r.devices === 1 ? "" : "s"}`;
  return `Rejected on ${n}: ${r.reason}`;
}

/**
 * The content-features warning, or undefined when every content feature is
 * shipped. Driven entirely by the server's content_features, which reads the
 * same fields that gate publishing and dataset and fingerprint uploads, so
 * the line cannot claim a state the server is not in.
 */
export function contentFeaturesLine(cf?: {
  key_encryption_key: boolean;
  custom_detectors: boolean;
  datasets: boolean;
  fingerprints: boolean;
}): string | undefined {
  if (!cf) return undefined;
  const off = [
    cf.custom_detectors ? undefined : "custom detectors",
    cf.datasets ? undefined : "datasets",
    cf.fingerprints ? undefined : "document fingerprints",
  ].filter((x): x is string => !!x);
  if (off.length === 0) return undefined;
  const last = off.pop() ?? "";
  const what = off.length > 0 ? `${off.join(", ")} and ${last}` : last;
  const shipped = `${what.charAt(0).toUpperCase()}${what.slice(1)} are not shipped to devices.`;
  return cf.key_encryption_key
    ? `Content features inactive: ${what} not configured. ${shipped}`
    : `Content features inactive: no key encryption key configured. ${shipped}`;
}
