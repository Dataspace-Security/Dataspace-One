// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";
import { PageHead, Segmented } from "./ui";
import {
  SEARCH_ICON_QUERY,
  THEME_IN_MENU_QUERY,
  Topbar,
  environmentLabel,
} from "./Topbar";
import { useThemeStore } from "../store/theme";

// Nothing here is about the network: every call fails quietly.
vi.stubGlobal(
  "fetch",
  vi.fn(() => Promise.reject(new Error("offline"))),
);

function viewport(matching: string[]) {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: matching.includes(query),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
}

function renderTopbar(onSearch = vi.fn()) {
  render(
    <TooltipProvider>
      <MemoryRouter>
        <Topbar
          session={{
            user_id: "u",
            tenant_id: "t",
            email: "o@example.com",
            role: "owner",
            may_view_evidence: true,
          }}
          onSignOut={() => {}}
          onSearch={onSearch}
        />
      </MemoryRouter>
    </TooltipProvider>,
  );
  return onSearch;
}

afterEach(() => {
  cleanup();
});

describe("Top-bar search", () => {
  it("is an icon button with a name under 640 px, and opens the palette", () => {
    viewport([SEARCH_ICON_QUERY]);
    const onSearch = renderTopbar();
    expect(screen.queryByRole("textbox")).toBeNull();
    const button = screen.getByRole("button", {
      name: "Search devices, users, incidents",
    });
    fireEvent.click(button);
    expect(onSearch).toHaveBeenCalledWith("");
  });

  it("is a 40 px touch target on a phone, like the top bar's other controls", () => {
    viewport([SEARCH_ICON_QUERY]);
    renderTopbar();
    const button = screen.getByRole("button", {
      name: "Search devices, users, incidents",
    });
    const classes = button.className.split(/\s+/);
    // ICON_BUTTON: 40 px below 1024 (max-lg), framed like the bell (RA5).
    expect(classes).toContain("max-lg:size-10");
    expect(classes).toContain("border");
  });

  it("is the search box from 640 px up", () => {
    viewport([]);
    renderTopbar();
    expect(
      screen.getByRole("textbox", { name: "Search devices, users, incidents" }),
    ).toBeTruthy();
  });
});

describe("Top-bar theme toggle on a phone", () => {
  it("leaves the bar below 768 px (it lives in the avatar menu there)", () => {
    viewport([SEARCH_ICON_QUERY, THEME_IN_MENU_QUERY]);
    renderTopbar();
    expect(screen.queryByRole("button", { name: /^Theme:/ })).toBeNull();
    // The avatar menu, which carries it, is still in the bar.
    expect(screen.getByRole("button", { name: "Account menu" })).toBeTruthy();
  });
});

describe("Top-bar theme toggle", () => {
  it("names the current theme and cycles it on click", () => {
    viewport([]);
    useThemeStore.setState({ theme: "system" });
    renderTopbar();
    const toggle = screen.getByRole("button", {
      name: "Theme: Matching your device. Click to change.",
    });
    fireEvent.click(toggle);
    expect(useThemeStore.getState().theme).toBe("light");
    expect(
      screen.getByRole("button", { name: "Theme: Light. Click to change." }),
    ).toBeTruthy();
  });
});

describe("PageHead", () => {
  it("stacks the actions under the title below 640 px", () => {
    render(<PageHead title="Add devices" actions={<button>Tokens</button>} />);
    const head = screen
      .getByRole("heading", { name: "Add devices" })
      .closest('[data-slot="page-head"]')!;
    // Column by default (phones), a row from sm (640 px) up.
    expect(head.className).toContain("flex-col");
    expect(head.className).toContain("sm:flex-row");
    const actions = head.querySelector('[data-slot="page-head-actions"]')!;
    expect(actions.className).toContain("flex-wrap");
  });
});

describe("Segmented", () => {
  it("stays inside the page width whatever the number of options: one row that scrolls, never two", () => {
    render(
      <Segmented
        label="Status"
        value="a"
        onChange={() => {}}
        options={[
          { value: "a", label: "New" },
          { value: "b", label: "Investigating" },
        ]}
      />,
    );
    const track = screen.getByRole("group", { name: "Status" });
    expect(track.className).toContain("flex-nowrap");
    expect(track.className).toContain("overflow-x-auto");
    expect(track.className).toContain("max-w-full");
  });
});

describe("Segmented, selected", () => {
  it("draws the selected option solid teal with the primary foreground", () => {
    render(
      <Segmented
        label="Range"
        value="a"
        onChange={() => {}}
        options={[
          { value: "a", label: "24 h" },
          { value: "b", label: "7 days" },
        ]}
      />,
    );
    const on = screen.getByRole("button", { name: "24 h" });
    const off = screen.getByRole("button", { name: "7 days" });
    expect(on.getAttribute("aria-pressed")).toBe("true");
    expect(on.className).toContain("from-primary");
    expect(on.className).toContain("text-primary-foreground");
    expect(off.className).not.toContain("from-primary");
    expect(off.className).toContain(
      "hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)]",
    );
  });
});

describe("Top-bar account menu", () => {
  it("opens What changed from the menu, and the panel outlives the menu", async () => {
    viewport([]);
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string) => {
        const body = url.includes("/me/releases/seen")
          ? { last_seen_release: "2026.11.0" }
          : url.includes("/releases")
            ? {
                current: "2026.11.1",
                releases: [
                  {
                    version: "2026.11.1",
                    date: "2026-11-27",
                    title: "Rail footer",
                    items: [],
                  },
                ],
              }
            : null;
        return body
          ? Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
          : Promise.reject(new Error("offline"));
      }),
    );
    renderTopbar();
    const trigger = screen.getByRole("button", { name: "Account menu" });
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
    const item = await screen.findByRole("menuitem", { name: /What changed/ });
    await vi.waitFor(() =>
      expect(item.getAttribute("data-disabled")).toBeNull(),
    );
    fireEvent.click(item);
    // The menu closes; the release-notes panel is open.
    expect(
      await screen.findByRole("dialog", { name: /What changed|Release/i }),
    ).toBeTruthy();
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("the licence pill", () => {
  function withLicense(
    license: { licensed: boolean; environment?: string } | null,
  ) {
    viewport([]);
    render(
      <TooltipProvider>
        <MemoryRouter>
          <Topbar
            session={{
              user_id: "u",
              tenant_id: "t",
              email: "o@example.com",
              role: "owner",
              may_view_evidence: true,
            }}
            license={license as never}
            onSignOut={() => {}}
            onSearch={() => {}}
          />
        </MemoryRouter>
      </TooltipProvider>,
    );
  }

  it("says Licensed on a licensed deployment", () => {
    withLicense({ licensed: true });
    expect(screen.getByText("Licensed")).toBeTruthy();
  });

  it("says nothing on an unlicensed deployment, as the licence banner does", () => {
    withLicense({ licensed: false });
    expect(screen.queryByText(/licensed/i)).toBeNull();
  });

  it("names the environment the operator set, with where the name comes from (O7)", () => {
    withLicense({ licensed: false, environment: "staging" });
    const chip = screen.getByText("Staging");
    expect(chip.getAttribute("data-env")).toBe("staging");
    expect(chip.getAttribute("title")).toBe(
      "The operator who runs this server marked it as Staging when starting it.",
    );
  });

  it("shows the environment and the licence side by side", () => {
    withLicense({ licensed: true, environment: "production" });
    expect(screen.getByText("Production")).toBeTruthy();
    expect(screen.getByText("Licensed")).toBeTruthy();
  });

  it("shows no environment chip when the server names none, never a guess", () => {
    withLicense({ licensed: false });
    for (const name of [
      "Production",
      "Staging",
      "Development",
      "Local",
      "Test",
    ])
      expect(screen.queryByText(name)).toBeNull();
    expect(document.querySelector(".env-pill")).toBeNull();
  });
});

describe("environmentLabel", () => {
  it("names each -environment value, and nothing else", () => {
    expect(environmentLabel("production")).toBe("Production");
    expect(environmentLabel("staging")).toBe("Staging");
    expect(environmentLabel("development")).toBe("Development");
    expect(environmentLabel("local")).toBe("Local");
    expect(environmentLabel("test")).toBe("Test");
    expect(environmentLabel(undefined)).toBeUndefined();
    expect(environmentLabel("qa")).toBeUndefined();
  });
});
