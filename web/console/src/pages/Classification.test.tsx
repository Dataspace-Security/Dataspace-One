// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Classification } from "./Classification";
import { PolicyContextSettings } from "./PolicyContextSettings";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function stubApi(
  extra?: (path: string, init?: RequestInit) => Response | undefined,
) {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    const hit = extra?.(path, init);
    if (hit) return hit;
    if (path === "/api/v1/classification/settings") {
      return Response.json({
        label_inheritance: true,
        review_days: 180,
        downgrade_approval: true,
      });
    }
    if (path === "/api/v1/classification/rules") {
      return Response.json({
        rules: [
          {
            id: "r1",
            name: "CAD",
            label: "RESTRICTED",
            users: [],
            groups: [],
            processes: ["acad.exe"],
            enabled: true,
          },
        ],
      });
    }
    if (path.startsWith("/api/v1/labels/reviews")) {
      return Response.json({
        labels: [
          {
            id: "l1",
            device_id: "d1",
            hostname: "LAPTOP-7",
            path: "C:\\plan.docx",
            label: "RESTRICTED",
            source: "manual",
            review_due_at: "2026-01-01T00:00:00Z",
            updated_at: "2025-01-01T00:00:00Z",
            expired: true,
          },
        ],
        expired: 1,
      });
    }
    if (path.startsWith("/api/v1/labels/history")) {
      return Response.json({
        history: [
          {
            id: "h1",
            device_id: "d1",
            hostname: "LAPTOP-7",
            path: "C:\\plan.docx",
            from_label: "RESTRICTED",
            to_label: "CONFIDENTIAL",
            source: "manual",
            actor: "admin@acme.in",
            justification: "published in the annual report",
            occurred_at: "2026-06-01T00:00:00Z",
          },
        ],
        current: null,
      });
    }
    return Response.json({});
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

it("shows rules, the downgrade rule, expired labels and a file's history", async () => {
  const fetch = stubApi();
  render(<Classification canEdit onUnauthenticated={vi.fn()} />);

  expect(await screen.findByText("CAD")).toBeTruthy();
  expect(
    await screen.findByText(/needs a second person to approve it/),
  ).toBeTruthy();
  expect(await screen.findByText("Needs reassessment")).toBeTruthy();
  expect(screen.getByText("1 expired")).toBeTruthy();

  const form = screen.getByRole("form", { name: "Find label history" });
  fireEvent.change(within(form).getByLabelText("Path"), {
    target: { value: "C:\\plan.docx" },
  });
  fireEvent.click(within(form).getByRole("button", { name: "Show history" }));
  const table = await screen.findByRole("table", { name: "Label changes" });
  expect(within(table).getByText("RESTRICTED → CONFIDENTIAL")).toBeTruthy();
  expect(
    within(table).getByText(/published in the annual report/),
  ).toBeTruthy();
  expect(
    fetch.mock.calls.some(([p]) => String(p).includes("path=C%3A%5Cplan.docx")),
  ).toBe(true);
});

it("adds a classification rule from the form", async () => {
  const fetch = stubApi((path, init) =>
    path === "/api/v1/classification/rules" && init?.method === "POST"
      ? Response.json({
          id: "r2",
          name: "Finance",
          label: "CONFIDENTIAL",
          users: [],
          groups: ["g1"],
          processes: [],
          enabled: true,
        })
      : undefined,
  );
  render(<Classification canEdit onUnauthenticated={vi.fn()} />);
  const form = await screen.findByRole("form", {
    name: "New classification rule",
  });
  fireEvent.change(within(form).getByLabelText("Rule name"), {
    target: { value: "Finance" },
  });
  fireEvent.change(within(form).getByLabelText("Directory group ids"), {
    target: { value: "g1" },
  });
  fireEvent.click(within(form).getByRole("button", { name: "Add rule" }));
  await vi.waitFor(() => {
    const post = fetch.mock.calls.find(
      ([p, i]) => p === "/api/v1/classification/rules" && i?.method === "POST",
    );
    expect(post).toBeTruthy();
    expect(JSON.parse(String(post![1]!.body))).toMatchObject({
      name: "Finance",
      groups: ["g1"],
      label: "CONFIDENTIAL",
    });
  });
});

it("hides edit controls from a reader", async () => {
  stubApi();
  render(<Classification canEdit={false} onUnauthenticated={vi.fn()} />);
  await screen.findByText("CAD");
  expect(
    screen.queryByRole("form", { name: "New classification rule" }),
  ).toBeNull();
  expect(screen.queryByRole("button", { name: "Keep for 90 days" })).toBeNull();
});

it("saves the policy context settings as lists", async () => {
  const fetch = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/api/v1/settings/policy-context" && init?.method === "PUT") {
      return Response.json({
        ...JSON.parse(String(init.body)),
        configured: true,
      });
    }
    return Response.json({
      configured: false,
      business_days: [],
      business_start: "",
      business_end: "",
      business_timezone: "",
      corporate_subnets: [],
      dns_suffixes: [],
      vpn_interfaces: [],
      sites: [],
      patch_max_age_days: 30,
    });
  });
  vi.stubGlobal("fetch", fetch);
  render(<PolicyContextSettings canEdit onUnauthenticated={vi.fn()} />);
  fireEvent.click(await screen.findByLabelText("Mon"));
  fireEvent.change(screen.getByPlaceholderText("09:00"), {
    target: { value: "09:00" },
  });
  fireEvent.change(screen.getByPlaceholderText("18:00"), {
    target: { value: "18:00" },
  });
  fireEvent.change(screen.getByPlaceholderText("utun, tun, wg"), {
    target: { value: "utun, wg" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Add a subnet" }));
  fireEvent.change(screen.getByLabelText("CIDR"), {
    target: { value: "10.20.0.0/16" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await screen.findByText(/Saved\./);
  const put = fetch.mock.calls.find(([, i]) => i?.method === "PUT")!;
  expect(JSON.parse(String(put[1]!.body))).toMatchObject({
    business_days: ["mon"],
    business_start: "09:00",
    business_end: "18:00",
    vpn_interfaces: ["utun", "wg"],
    corporate_subnets: [{ cidr: "10.20.0.0/16" }],
  });
});
