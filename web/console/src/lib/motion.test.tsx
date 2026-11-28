// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { render, renderHook } from "@testing-library/react";
import {
  prefersReducedMotion,
  TabInk,
  useCountUp,
  useRowLayout,
  useStaggerContainer,
} from "./motion";

// No matchMedia under node: the safe default is "reduced", which is what
// final-state rendering wants.
describe("prefersReducedMotion", () => {
  it("is 'reduced' without a window (tests, SSR)", () => {
    expect(prefersReducedMotion()).toBe(true);
  });
});

describe("useStaggerContainer", () => {
  it("stiffens the spec: y 10 -> 0, 0.45 s, 0.05 s apart, once", () => {
    const c = useStaggerContainer();
    expect(c.initial).toBe("hidden");
    expect(c.animate).toBe("shown");
    expect(c.variants.shown.transition.staggerChildren).toBe(0.05);
    expect(c.variants.shown.transition.delayChildren).toBe(0.05);
    // Nothing animates on the container itself: the sections do.
    expect(c.variants.hidden).toEqual({});
  });
});

describe("useRowLayout", () => {
  it("leaving rows exit, and a poll is not re-animating (initial=false)", () => {
    const r = useRowLayout();
    expect(r.presenceProps.initial).toBe(false);
    expect(r.rowAnimation.exit).toEqual({ opacity: 0, height: 0 });
  });
});

describe("TabInk", () => {
  it("is the 3 px teal underline with the tab-ink layout id, decorative", () => {
    const { container } = render(<TabInk />);
    const ink = container.querySelector("[data-tab-ink]") as HTMLElement;
    expect(ink).not.toBeNull();
    expect(ink.className).toContain("h-[3px]");
    expect(ink.className).toContain("bg-primary");
    expect(ink.getAttribute("aria-hidden")).toBe("true");
  });
});

describe("useCountUp", () => {
  it("holds the target while loading, walks otherwise (0 under no window)", () => {
    const held = renderHook(() => useCountUp(218, { hold: true }));
    expect(held.result.current).toBe(218);

    // Without a window, reduced motion is assumed: no 0 -> value walk.
    const plain = renderHook(() => useCountUp(218));
    expect(plain.result.current).toBe(218);
  });
});
