// @vitest-environment jsdom
// The pre-revamp Billing & plan behaviour the restyle must keep: the
// owner/admin/auditor gates, the cancel-with-reason and keep flows, the
// payment-method actions (Update card is never pre-disabled), the details
// form (Enter submits), every invoice with no pager, the card shown only as
// what the API returns, and sub-reads that fail without blanking the page.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      billing: vi.fn(),
      billingInvoices: vi.fn(),
      retention: vi.fn(),
      billingSummary: vi.fn(),
      cancelSubscription: vi.fn(),
      keepSubscription: vi.fn(),
      putBillingDetails: vi.fn(),
    },
  };
});

import { api, type BillingInvoice, type BillingSummary } from "../lib/api";
import { Billing, deletionCapLabel } from "./Billing";

const m = api as unknown as Record<string, ReturnType<typeof vi.fn>>;

function summary(over: Partial<BillingSummary> = {}): BillingSummary {
  return {
    plan: "team",
    trial_of: null,
    cycle: "yearly",
    region: "ap-south-1",
    seats: { used: 14, limit: 25, left: 11, near_cap: false },
    pending_plan: null,
    period_ends_at: "2027-04-01T00:00:00Z",
    trial_ends_at: null,
    cancel_at_period_end: false,
    totals: {
      per_seat_paise: 0,
      monthly_paise: 0,
      period_paise: 0,
      currency: "INR",
      custom: true,
    },
    details: {
      legal_name: "Acme India Pvt Ltd",
      gstin: "27AAAAA0000A1Z2",
      invoice_email: "finance@acme.in",
      po_number: "",
    },
    payment_method: {
      kind: "card",
      card_last4: "4242",
      card_expiry: "08/28",
      provider: "dry-run",
    },
    plans: [
      {
        key: "team",
        name: "Team",
        monthly_paise: 0,
        yearly_paise: 0,
        max_devices: 25,
        custom: false,
        features: ["Warn and block"],
        includes: [],
        retention_cap_days: 90,
      },
      {
        key: "enterprise",
        name: "Enterprise",
        monthly_paise: 0,
        yearly_paise: 0,
        max_devices: 0,
        custom: true,
        features: ["Everything"],
        includes: [],
        retention_cap_days: 0,
      },
    ],
    ...over,
  };
}

const invoices: BillingInvoice[] = Array.from({ length: 14 }, (_, i) => ({
  id: `inv-${i}`,
  number: `INV-2026-${String(i).padStart(4, "0")}`,
  period_start: "2026-04-01T00:00:00Z",
  period_end: "2027-04-01T00:00:00Z",
  seats: 25,
  amount_paise: 15000000,
  currency: "INR",
  status: i === 0 ? "open" : "paid",
  reference: "",
  pdf_url: null,
  created_at: "2026-04-01T00:00:00Z",
}));

function page(role = "owner") {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Billing
          session={{
            user_id: "u",
            tenant_id: "t",
            email: `${role}@acme.in`,
            role,
            may_view_evidence: false,
          }}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

beforeEach(() => {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: false,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
  m.billing!.mockResolvedValue(summary());
  m.billingInvoices!.mockResolvedValue(invoices);
  m.retention!.mockRejectedValue(new Error("no retention"));
  m.billingSummary!.mockRejectedValue(new Error("no ledger"));
  m.putBillingDetails!.mockResolvedValue({});
  m.keepSubscription!.mockResolvedValue({});
  m.cancelSubscription!.mockResolvedValue({ notified: "owner@acme.in" });
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("Billing & plan", () => {
  it("survives failed retention and ledger reads, and lists every invoice with no pager", async () => {
    page();
    expect(await screen.findByText("INV-2026-0013")).toBeTruthy();
    expect(screen.getByText("INV-2026-0000")).toBeTruthy();
    expect(screen.queryByText(/Rows per page/)).toBeNull();
    expect(
      screen.getByText(/The ledger is not readable on this deployment/),
    ).toBeTruthy();
    expect(screen.getByText("not readable")).toBeTruthy();
    // No forecast in the summary: the slot says why there is no figure,
    // and no tax column is drawn (the ledger records no tax).
    expect(screen.getByText("next invoice · priced by contract")).toBeTruthy();
    expect(screen.getByText("Billed in INR · ledger amounts")).toBeTruthy();
    expect(screen.queryByText("GST")).toBeNull();
    // PDFs are not generated yet: the slot stays, with the reason, and
    // offers no download.
    const pdf = screen.getAllByText("No PDF yet")[0]!;
    expect(pdf.getAttribute("title")).toBe("PDF not generated yet");
    expect(screen.queryByRole("link", { name: /PDF/ })).toBeNull();
    expect(
      screen.getByRole("link", { name: /Export CSV/ }).getAttribute("href"),
    ).toBe("/api/v1/billing/invoices.csv");
  });

  it("is titled Billing & usage, as the mockup, and sets the PO placeholder in the sans face", async () => {
    page();
    expect(
      await screen.findByRole("heading", { level: 1, name: "Billing & usage" }),
    ).toBeTruthy();
    const po = await screen.findByLabelText("PO number (optional)");
    expect(po.className).toContain("placeholder:font-sans");
  });

  it("shows the card only as its last four digits and expiry", async () => {
    page();
    expect(await screen.findByText("•••• 4242")).toBeTruthy();
    expect(screen.getByText(/expires 08\/28/i)).toBeTruthy();
  });

  it("shows the server's message when the first load fails", async () => {
    m.billing!.mockRejectedValue(new Error("billing offline"));
    page();
    expect(await screen.findByText("billing offline")).toBeTruthy();
  });

  it("an owner cancels with a reason and keeps", async () => {
    page("owner");
    fireEvent.click(await screen.findByRole("button", { name: "Plans" }));
    expect(screen.getByRole("button", { name: "Current plan" })).toBeTruthy();
    // The plans compare from their own fields, with no list price.
    expect(screen.getByRole("heading", { name: "Compare plans" })).toBeTruthy();
    expect(screen.getByText("Up to 25")).toBeTruthy();
    expect(screen.getByText("No device limit")).toBeTruthy();
    expect(screen.getByText("Deletion cap")).toBeTruthy();
    expect(screen.queryByText("No cap")).toBeNull();
    expect(screen.getAllByText("Custom pricing")).toHaveLength(2);
    expect(screen.queryByText(/₹.*\/ device/)).toBeNull();
    expect(
      screen.getByRole("link", { name: /Contact us$/ }).getAttribute("href"),
    ).toMatch(/^mailto:/);

    fireEvent.click(
      screen.getByRole("button", { name: "Cancel subscription…" }),
    );
    expect(screen.getByText("Cancel at period end?")).toBeTruthy();
    const confirm = screen.getByRole("button", {
      name: "Cancel at period end",
    });
    expect((confirm as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "moving on" },
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(m.cancelSubscription).toHaveBeenCalledWith("moving on"),
    );
    expect(
      await screen.findByText(
        "Subscription ends at period end (owner@acme.in). You can undo until then.",
      ),
    ).toBeTruthy();
  });

  it("an owner keeps a subscription that is cancelling", async () => {
    m.billing!.mockResolvedValue(summary({ cancel_at_period_end: true }));
    page("owner");
    fireEvent.click(
      await screen.findByRole("button", { name: /Keep subscription/ }),
    );
    await waitFor(() => expect(m.keepSubscription).toHaveBeenCalled());
    expect(
      await screen.findByText("Kept. The subscription renews as before."),
    ).toBeTruthy();
  });

  it("an admin edits details and payment method but not the plan", async () => {
    page("admin");
    await screen.findByText("INV-2026-0000");
    expect(screen.queryByRole("button", { name: "Plans" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Cancel subscription…" }),
    ).toBeNull();
    expect(
      screen.getByRole("link", { name: /Contact us about seats/ }),
    ).toBeTruthy();

    // Update card is not pre-disabled: the server's answer is the point.
    const update = screen.getByRole("button", { name: "Update card" });
    expect((update as HTMLButtonElement).disabled).toBe(false);
    m.putBillingDetails!.mockRejectedValueOnce(
      new Error("no payment provider is connected"),
    );
    fireEvent.click(update);
    expect(
      await screen.findByText("no payment provider is connected"),
    ).toBeTruthy();

    // Enter in the details form submits it.
    const po = screen.getByLabelText("PO number (optional)");
    fireEvent.change(po, { target: { value: "PO-1" } });
    fireEvent.submit(po.closest("form")!);
    await waitFor(() =>
      expect(m.putBillingDetails).toHaveBeenLastCalledWith({
        legal_name: "Acme India Pvt Ltd",
        gstin: "27AAAAA0000A1Z2",
        invoice_email: "finance@acme.in",
        po_number: "PO-1",
        payment_method_kind: "card",
      }),
    );
  });

  it("a trial shows its end date and days left, or says it has no end date", async () => {
    const ends = new Date(Date.now() + 5 * 86_400_000 - 60_000).toISOString();
    m.billing!.mockResolvedValue(
      summary({ plan: "trial", period_ends_at: null, trial_ends_at: ends }),
    );
    page("admin");
    expect(
      await screen.findByText(/trial · ends .* · 5 days left/),
    ).toBeTruthy();
    cleanup();
    m.billing!.mockResolvedValue(
      summary({ plan: "trial", period_ends_at: null, trial_ends_at: null }),
    );
    page("admin");
    expect(await screen.findByText("trial · no end date")).toBeTruthy();
  });

  it("checks the GSTIN before it can be saved", async () => {
    page("admin");
    const gst = await screen.findByLabelText("GSTIN");
    fireEvent.change(gst, { target: { value: "QA-TEST" } });
    expect(screen.getByText(/15 letters and digits/)).toBeTruthy();
    const save = screen.getByRole("button", { name: "Save details" });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    fireEvent.submit(gst.closest("form")!);
    expect(m.putBillingDetails).not.toHaveBeenCalled();
    fireEvent.change(gst, { target: { value: "27aaaaa0000a1z2" } });
    expect(screen.queryByText(/15 letters and digits/)).toBeNull();
    expect((save as HTMLButtonElement).disabled).toBe(false);
  });

  it("invoice billing is refused off yearly Team and Enterprise", async () => {
    m.billing!.mockResolvedValue(summary({ cycle: "monthly" }));
    page("admin");
    const sw = await screen.findByRole("button", {
      name: "Switch to invoice billing",
    });
    expect((sw as HTMLButtonElement).disabled).toBe(true);
    expect(sw.getAttribute("title")).toBe(
      "Available on yearly Team and on Enterprise",
    );
  });

  it("an auditor reads with every control off", async () => {
    page("auditor");
    await screen.findByText("INV-2026-0000");
    expect(screen.queryByRole("button", { name: "Plans" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Update card" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save details" })).toBeNull();
    // The details read as text, not as fields an auditor could change.
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByText("Acme India Pvt Ltd")).toBeTruthy();
  });

  it("warns near the seat cap with a contact link for admins", async () => {
    m.billing!.mockResolvedValue(
      summary({ seats: { used: 24, limit: 25, left: 1, near_cap: true } }),
    );
    page("admin");
    expect(await screen.findByText("1 device seat left.")).toBeTruthy();
    expect(screen.getByRole("link", { name: /^Contact us$/ })).toBeTruthy();
  });
});

describe("deletionCapLabel", () => {
  it("says only a capped plan deletes, and reads a plan's retention promise as a minimum", () => {
    expect(
      deletionCapLabel({
        retention_cap_days: 30,
        features: ["30-day retention"],
      }),
    ).toBe("30 days");
    expect(
      deletionCapLabel({
        retention_cap_days: 0,
        features: ["Warn and block", "1-year retention"],
      }),
    ).toBe("None — keeps at least 1 year");
    expect(
      deletionCapLabel({
        retention_cap_days: 0,
        features: ["Audit export, 7-year retention"],
      }),
    ).toBe("None — keeps at least 7 years");
    expect(
      deletionCapLabel({ retention_cap_days: 0, features: ["Everything"] }),
    ).toBe("None");
    expect(deletionCapLabel({ retention_cap_days: 730, features: [] })).toBe(
      "2 years",
    );
  });
});

describe("Billing extras (GC11)", () => {
  it("shows the forecast next invoice as a stat and an Upcoming row, and links real PDFs", async () => {
    m.billing!.mockResolvedValue(
      summary({
        next_invoice: {
          at: "2027-04-01T00:00:00Z",
          plan: "team",
          cycle: "monthly",
          seats: 25,
          period_start: "2027-04-01T00:00:00Z",
          period_end: "2027-05-01T00:00:00Z",
          amount_paise: 2300000,
          currency: "INR",
        },
      } as never),
    );
    m.billingInvoices!.mockResolvedValue([
      { ...invoices[0]!, pdf_url: "/api/v1/billing/invoices/x/pdf" },
    ] as never);
    page();
    expect(await screen.findByText(/next invoice · /)).toBeTruthy();
    expect(screen.getByText(/Upcoming · /)).toBeTruthy();
    expect(screen.getByText("Not issued")).toBeTruthy();
    expect(screen.getByRole("link", { name: /PDF/ }).getAttribute("href")).toBe(
      "/api/v1/billing/invoices/x/pdf",
    );
  });
});
