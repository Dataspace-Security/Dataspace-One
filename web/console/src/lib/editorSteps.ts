/** The policy editor's five steps, in order (PolicyEditor). */
export const UI_STEPS = ["what", "where", "then", "who", "review"] as const;
export type UiStep = (typeof UI_STEPS)[number];

/** A step named in an address (?step=), or undefined for anything else. */
export function uiStepOf(raw: string | null | undefined): UiStep | undefined {
  return (UI_STEPS as readonly string[]).includes(raw ?? "")
    ? (raw as UiStep)
    : undefined;
}
