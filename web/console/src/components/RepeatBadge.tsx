/**
 * The repeat-incidents indicator (PRD 4/5) beside a person on the incident
 * views and the people-risk card. Rule 23: it says "to review", and its
 * tooltip says it is not a finding; nothing about it acts on anyone.
 */
export function RepeatBadge({
  repeat,
  count,
}: {
  repeat?: boolean;
  count?: number;
}) {
  if (!repeat) return null;
  const title = `${count ?? "Several"} incidents for this person recently. An indicator to review, not a finding; it does not block or report anyone.`;
  return (
    <span
      className="inline-flex items-center rounded-full border border-tone-warning-dot/40 bg-tone-warning-bg px-1.5 py-px text-[11px] font-medium text-tone-warning-fg"
      title={title}
      data-testid="repeat-badge"
    >
      Repeat{count ? ` · ${count}` : ""}
      <span className="sr-only">: {title}</span>
    </span>
  );
}
