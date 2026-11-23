import { shortPath } from "./format";

/**
 * How the person an incident or event is about is shown in the console.
 *
 * One function, called everywhere a subject's name appears in the triage
 * inbox (rows, the preview, bulk results), so how a user reference is
 * displayed -- in full today, pseudonymised in lists later -- is decided in
 * exactly one place and can be swapped without touching the pages.
 *
 * `where` says which surface is asking: "list" for a row among many, "case"
 * for one opened incident. Both show the same thing for now.
 */
export function subjectLabel(
  ref: string | undefined | null,
  where: "list" | "case" = "list",
): string {
  const value = (ref ?? "").trim();
  if (!value) return "unknown user";
  return shortPath(value, where === "list" ? 28 : 32);
}

/** The full reference, for a title attribute; empty when there is none. */
export function subjectTitle(
  ref: string | undefined | null,
  _where: "list" | "case" = "list",
): string {
  return (ref ?? "").trim();
}
