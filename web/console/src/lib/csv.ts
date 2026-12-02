/**
 * CSV for the console's client-side exports: every export builds its file
 * in the browser from rows already on screen, through these two helpers.
 *
 * A cell that a spreadsheet would read as a formula -- one starting with
 * =, +, -, @, a tab or a carriage return (OWASP, CSV injection) -- is
 * prefixed with a single quote, so a hostname, a reason or a display name
 * typed by someone else can never run in the reader's spreadsheet. A cell
 * holding a comma, a quote or a line break is quoted, quotes doubled.
 */
const FORMULA = /^[=+\-@\t\r]/;

/** One CSV cell. Strings as they are; other values as JSON (numbers and
 *  booleans read as themselves); null and undefined as empty. */
export function csvCell(v: unknown): string {
  let t =
    v == null ? "" : typeof v === "string" ? v : (JSON.stringify(v) ?? "");
  if (FORMULA.test(t)) t = `'${t}`;
  return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
}

/** One CSV line from its cells. */
export function csvLine(cells: readonly unknown[]): string {
  return cells.map(csvCell).join(",");
}

/** A whole CSV file: the header line, then one line per row. */
export function toCsv(
  head: readonly string[],
  rows: readonly (readonly unknown[])[],
): string {
  return [csvLine(head), ...rows.map(csvLine)].join("\n");
}
