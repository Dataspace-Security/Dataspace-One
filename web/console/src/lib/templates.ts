/**
 * The template gallery's glue: the server's catalogue
 * (lib/api's policyApi.templates) into the editor's own state.
 *
 * A template's document is the shape the editor's form was written for --
 * the server's catalogue test pins it -- so choosing one runs through the
 * same stateFromDetail an opened policy does, and the editor pre-filled
 * from it shows nothing in its pass-through notice: one control per
 * clause, and the rule the server would store is exactly the rule the
 * form will write back.
 */
import type { PolicyTemplate } from "./api";
import {
  emptyEditorState,
  stateFromDetail,
  type EditorState,
} from "./policyForm";

/** The badge a card shows for its verdict: the gallery's three. */
export const VERDICT_BADGES: Record<string, string> = {
  log: "Record",
  warn: "Warn",
  block: "Block",
};

export function verdictBadge(verdict: string): string {
  return VERDICT_BADGES[verdict] ?? verdict;
}

/**
 * The editor state a card opens: the template's name, severity and document
 * through the form's own reader, so the card and the editor can never
 * disagree about the rule. The policy starts out of the bundle: the card
 * promises a pre-fill, not a publish, and the editor's "start in" control
 * is where Simulate becomes Notify or Enforce.
 */
export function templateEditorState(
  tpl: PolicyTemplate,
  evalOrder: number,
): EditorState {
  const state = stateFromDetail({
    Name: tpl.name,
    Severity: tpl.severity,
    EvalOrder: evalOrder,
    Enabled: false,
    document: tpl.document,
  });
  // The form's reader leaves enabled at its stored value; a template is a
  // draft, and a draft is never switched on by a click.
  state.enabled = false;
  return state;
}

/**
 * An eval order that does not sit on a policy the tenant already has:
 * the editor's default of 100 is what a brand-new workspace gets, and a
 * workspace with policies near it is where the order matters.
 */
export function nextEvalOrder(existing: readonly { EvalOrder: number }[]): number {
  if (existing.length === 0) return emptyEditorState().evalOrder;
  const max = Math.max(...existing.map((p) => p.EvalOrder));
  return max + 10;
}
