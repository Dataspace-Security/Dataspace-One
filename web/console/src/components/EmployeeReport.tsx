import type { EmployeeReport } from "../lib/api";
import { shortText } from "../lib/format";

/**
 * The employee's own "Report as false positive" on the message this event
 * showed them, shown on the event the way a justification is: their words,
 * if they left any, are the first thing an analyst triaging it should read.
 */
export function EmployeeReportNote({ report }: { report?: EmployeeReport }) {
  if (!report) return null;
  return (
    <div
      className="text-xs text-muted-foreground mt-1.5"
      style={{ margin: 0 }}
      title={report.comment || undefined}
    >
      reported by the employee as a false positive
      {report.comment ? `: “${shortText(report.comment, 120)}”` : ""}
    </div>
  );
}
