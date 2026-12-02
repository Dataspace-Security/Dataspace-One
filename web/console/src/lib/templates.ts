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
import type { PolicyDocument, PolicyTemplate } from "./api";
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
 * The template's rule with its employee message in place. The catalogue
 * sends a template's message once, at the top level (`message`), and
 * leaves the document's own action.message empty; a rule built from the
 * document alone would show the employee nothing. The document's own
 * message, when it has one, wins.
 */
export function templateDocument(tpl: PolicyTemplate): PolicyDocument {
  const doc = tpl.document;
  const action = doc?.action;
  if (!tpl.message || !action || action.message) return doc;
  return { ...doc, action: { ...action, message: tpl.message } };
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
    document: templateDocument(tpl),
  });
  // The form's reader leaves enabled at its stored value; a template is a
  // draft, and a draft is never switched on by a click.
  state.enabled = false;
  // Where it came from (GA25) and its one plain sentence as the list's
  // description line, which the author can change before saving.
  state.templateId = tpl.id;
  state.description = (tpl.sentence ?? "").slice(0, 300);
  return state;
}

/**
 * An eval order that does not sit on a policy the tenant already has:
 * the editor's default of 100 is what a brand-new workspace gets, and a
 * workspace with policies near it is where the order matters.
 */
export function nextEvalOrder(
  existing: readonly { EvalOrder: number }[],
): number {
  if (existing.length === 0) return emptyEditorState().evalOrder;
  const max = Math.max(...existing.map((p) => p.EvalOrder));
  return max + 10;
}
