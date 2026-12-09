// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { checkA11y, formatIssues } from "./a11y";

function region(html: string, lang = "en"): HTMLElement {
  const div = document.createElement("div");
  if (lang) div.lang = lang;
  div.innerHTML = html;
  document.body.replaceChildren(div);
  return div;
}

const rules = (html: string, lang?: string) =>
  checkA11y(region(html, lang)).map((i) => i.rule);

describe("the accessibility checker", () => {
  it("passes well-formed markup", () => {
    const issues = checkA11y(
      region(`
        <h1>Title</h1>
        <form>
          <label for="a">Name</label><input id="a" />
          <label>Why <textarea></textarea></label>
          <input aria-label="Search" type="search" />
          <fieldset><legend>Kind</legend><label><input type="radio" name="k" /> USB</label></fieldset>
          <button type="submit">Send</button>
          <button aria-label="Close"><svg aria-hidden="true"></svg></button>
        </form>
        <h2 id="h">List</h2>
        <section aria-labelledby="h"><a href="/x">Open</a><img alt="" src="x.png" /></section>
      `),
    );
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("finds each kind of failure", () => {
    expect(rules(`<input id="x" />`)).toContain("label");
    expect(rules(`<select></select>`)).toContain("label");
    expect(rules(`<button></button>`)).toContain("name");
    expect(rules(`<a href="/x"><svg></svg></a>`)).toContain("name");
    expect(rules(`<img src="x.png" />`)).toContain("img-alt");
    expect(rules(`<div role="buton">x</div>`)).toContain("aria-role");
    expect(rules(`<div aria-labelledby="nope">x</div>`)).toContain("aria-ref");
    expect(rules(`<p id="d">a</p><p id="d">b</p>`)).toContain("duplicate-id");
    expect(rules(`<button tabindex="3">Go</button>`)).toContain("tabindex");
    expect(
      rules(`<div aria-hidden="true"><button>Go</button></div>`),
    ).toContain("aria-hidden-focus");
    expect(rules(`<h1>A</h1><h3>B</h3>`)).toContain("heading-order");
    expect(rules(`<p class="bg-muted text-muted-foreground">x</p>`)).toContain(
      "contrast",
    );
    expect(rules(`<p class="text-foreground/50">x</p>`)).toContain("contrast");
    expect(rules(`<p class="text-gray-400">x</p>`)).toContain("contrast");
    expect(rules(`<p>x</p>`, "")).toContain("lang");
  });

  it("ignores what is hidden from everyone", () => {
    expect(rules(`<div hidden><input /></div>`)).toEqual([]);
  });
});
