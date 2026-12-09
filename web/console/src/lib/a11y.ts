/**
 * A small WCAG 2.1 AA checker for rendered DOM, run by the portal's tests
 * (PRD 40). axe-core is not a dependency of this console, and adding it for
 * a handful of pages was judged heavier than the rules we need, so this
 * covers the AA failures a component test can see without a browser:
 *
 *  - 1.1.1 non-text content: <img> without alt; role="img" without a name.
 *  - 1.3.1 / 4.1.2 name, role, value: form fields without a label; buttons
 *    and links without an accessible name; unknown ARIA roles; aria-*
 *    references to ids that do not exist; duplicate ids.
 *  - 1.3.1 headings: a heading level skipped (h1 then h3).
 *  - 2.1.1 / 2.4.3 keyboard and focus order: positive tabindex; focusable
 *    content inside aria-hidden.
 *  - 3.1.1 language of page: the checked root, or an ancestor, has lang.
 *  - 1.4.3 contrast, by token: the class pairs this design system knows to
 *    fall under 4.5:1 (muted text on a muted surface, faded text). Real
 *    colour contrast needs a renderer; the live UI gate sweeps that.
 *
 * What it does not do: compute colours, judge alt text quality, or check
 * anything that needs layout (target size, reflow). Each issue names the
 * WCAG criterion, so a failing test says what to fix.
 */

export interface A11yIssue {
  rule: string;
  wcag: string;
  message: string;
  element: string;
}

// WAI-ARIA 1.2 roles (abstract roles excluded: they are not to be used).
const ROLES = new Set(
  (
    "alert alertdialog application article banner blockquote button caption cell checkbox code " +
    "columnheader combobox complementary contentinfo definition deletion dialog directory document " +
    "emphasis feed figure form generic grid gridcell group heading img insertion link list listbox " +
    "listitem log main marquee math menu menubar menuitem menuitemcheckbox menuitemradio meter " +
    "navigation none note option paragraph presentation progressbar radio radiogroup region row " +
    "rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong " +
    "subscript superscript switch tab table tablist tabpanel term textbox time timer toolbar tooltip " +
    "tree treegrid treeitem"
  ).split(" "),
);

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function describe(el: Element): string {
  const id = el.id ? `#${el.id}` : "";
  const text = (el.textContent || "").trim().slice(0, 40);
  return `<${el.tagName.toLowerCase()}${id}>${text ? ` "${text}"` : ""}`;
}

function byIdText(doc: Document | ShadowRoot, ids: string): string {
  return ids
    .split(/\s+/)
    .filter(Boolean)
    .map(
      (id) => (doc as Document).getElementById?.(id)?.textContent?.trim() ?? "",
    )
    .join(" ")
    .trim();
}

/** accessibleName approximates the accname algorithm for the cases the
 *  console uses: aria-labelledby, aria-label, a <label>, text content,
 *  an image's alt, title. */
export function accessibleName(el: Element): string {
  const root = el.getRootNode() as Document;
  const labelledby = el.getAttribute("aria-labelledby");
  if (labelledby) {
    const t = byIdText(root, labelledby);
    if (t) return t;
  }
  const label = el.getAttribute("aria-label")?.trim();
  if (label) return label;
  if (el.id) {
    const forLabel = Array.from(root.querySelectorAll("label[for]")).find(
      (l) => l.getAttribute("for") === el.id,
    );
    if (forLabel?.textContent?.trim()) return forLabel.textContent.trim();
  }
  const wrapping = el.closest("label");
  if (wrapping?.textContent?.trim()) return wrapping.textContent.trim();
  const tag = el.tagName.toLowerCase();
  if (tag !== "input" && tag !== "select" && tag !== "textarea") {
    const text = (el.textContent || "").trim();
    if (text) return text;
    const img = el.querySelector("img[alt]");
    if (img?.getAttribute("alt")?.trim())
      return img.getAttribute("alt")!.trim();
  }
  if (tag === "input") {
    const type = (el.getAttribute("type") || "").toLowerCase();
    if ((type === "submit" || type === "button") && el.getAttribute("value")) {
      return el.getAttribute("value")!;
    }
  }
  return el.getAttribute("title")?.trim() ?? "";
}

function hidden(el: Element): boolean {
  return !!el.closest('[hidden], [aria-hidden="true"]');
}

/** Class tokens that fall under 4.5:1 in this design system. */
function lowContrast(cls: string): string | undefined {
  const tokens = cls.split(/\s+/);
  if (tokens.includes("bg-muted") && tokens.includes("text-muted-foreground")) {
    return "muted text on a muted surface (about 4.3:1)";
  }
  const faded = tokens.find(
    (tk) => /^text-[a-z-]+\/(\d+)$/.test(tk) && Number(tk.split("/")[1]) < 70,
  );
  if (faded) return `${faded} fades text below 4.5:1`;
  const opacity = tokens.find(
    (tk) => /^opacity-(\d+)$/.test(tk) && Number(tk.slice(8)) < 70,
  );
  if (opacity) return `${opacity} fades text below 4.5:1`;
  const light = tokens.find((tk) =>
    /^text-(gray|slate|zinc|neutral)-(100|200|300|400)$/.test(tk),
  );
  if (light) return `${light} is too light for text on a light surface`;
  return undefined;
}

/** checkA11y runs every rule over root and returns what fails. */
export function checkA11y(root: Element): A11yIssue[] {
  const issues: A11yIssue[] = [];
  const add = (rule: string, wcag: string, message: string, el: Element) =>
    issues.push({ rule, wcag, message, element: describe(el) });
  const all = [root, ...Array.from(root.querySelectorAll("*"))];

  if (
    !root.closest('[lang]:not([lang=""])') &&
    !root.ownerDocument?.documentElement.getAttribute("lang")
  ) {
    add(
      "lang",
      "3.1.1",
      "no lang attribute on the page or the checked region",
      root,
    );
  }

  const ids = new Map<string, number>();
  for (const el of all) {
    if (el.id) ids.set(el.id, (ids.get(el.id) ?? 0) + 1);
  }
  for (const [id, n] of ids) {
    if (n > 1)
      add(
        "duplicate-id",
        "4.1.1",
        `id "${id}" is used ${n} times`,
        all.find((e) => e.id === id)!,
      );
  }

  let lastHeading = 0;
  for (const el of all) {
    const tag = el.tagName.toLowerCase();
    if (
      el.getAttribute("aria-hidden") === "true" &&
      el.querySelector(FOCUSABLE)
    ) {
      add(
        "aria-hidden-focus",
        "4.1.2",
        "focusable content inside aria-hidden",
        el,
      );
    }
    if (hidden(el)) continue;

    const role = el.getAttribute("role");
    if (role) {
      for (const r of role.split(/\s+/)) {
        if (!ROLES.has(r)) add("aria-role", "4.1.2", `unknown role "${r}"`, el);
      }
    }
    for (const attr of [
      "aria-labelledby",
      "aria-describedby",
      "aria-controls",
    ]) {
      const v = el.getAttribute(attr);
      if (!v) continue;
      for (const id of v.split(/\s+/).filter(Boolean)) {
        if (!ids.has(id) && !el.ownerDocument?.getElementById(id)) {
          add(
            "aria-ref",
            "4.1.2",
            `${attr} names "${id}", which does not exist`,
            el,
          );
        }
      }
    }

    const tabindex = el.getAttribute("tabindex");
    if (tabindex && Number(tabindex) > 0)
      add(
        "tabindex",
        "2.4.3",
        `tabindex="${tabindex}" overrides the focus order`,
        el,
      );

    if (tag === "img" && !el.hasAttribute("alt"))
      add("img-alt", "1.1.1", "image without alt", el);
    if (role === "img" && !accessibleName(el))
      add("img-alt", "1.1.1", 'role="img" without a name', el);

    const isField =
      (tag === "input" &&
        !["hidden", "submit", "button", "reset", "image"].includes(
          (el.getAttribute("type") || "").toLowerCase(),
        )) ||
      tag === "select" ||
      tag === "textarea" ||
      role === "textbox" ||
      role === "combobox" ||
      role === "switch" ||
      role === "checkbox" ||
      role === "radio";
    if (isField && !accessibleName(el))
      add("label", "1.3.1", "form field without a label", el);

    if (
      (tag === "button" ||
        role === "button" ||
        (tag === "a" && el.hasAttribute("href")) ||
        role === "link" ||
        role === "tab") &&
      !accessibleName(el)
    ) {
      add(
        "name",
        "4.1.2",
        `${tag === "a" ? "link" : "button"} without an accessible name`,
        el,
      );
    }

    const m = /^h([1-6])$/.exec(tag);
    const level = m
      ? Number(m[1])
      : role === "heading"
        ? Number(el.getAttribute("aria-level") || 2)
        : 0;
    if (level) {
      if (lastHeading && level > lastHeading + 1) {
        add("heading-order", "1.3.1", `h${level} follows h${lastHeading}`, el);
      }
      lastHeading = level;
    }

    const cls = el.getAttribute("class");
    if (cls && (el.textContent || "").trim()) {
      const why = lowContrast(cls);
      if (why) add("contrast", "1.4.3", why, el);
    }
  }
  return issues;
}

/** formatIssues is a test failure message: one line per issue. */
export function formatIssues(issues: A11yIssue[]): string {
  return issues
    .map((i) => `[${i.wcag} ${i.rule}] ${i.message}: ${i.element}`)
    .join("\n");
}
