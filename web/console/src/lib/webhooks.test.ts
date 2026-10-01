import { describe, expect, it } from "vitest";
import type { WebhookDelivery, WebhookEndpoint } from "./api";
import {
  canAddEndpoint,
  canRetry,
  deliveryStatus,
  endpointStatus,
  endpointSummary,
  eventDescription,
  hostOf,
  isPrivateHost,
  urlProblem,
  WEBHOOK_EVENTS,
} from "./webhooks";

function delivery(over: Partial<WebhookDelivery> = {}): WebhookDelivery {
  return {
    id: "d1",
    endpoint_id: "e1",
    host: "hooks.slack.com",
    event: "incident.created",
    state: "delivered",
    attempt: 1,
    max_attempts: 5,
    status: 200,
    duration_ms: 180,
    created_at: "2026-10-01T10:00:00Z",
    ...over,
  };
}

function endpoint(over: Partial<WebhookEndpoint> = {}): WebhookEndpoint {
  return {
    id: "e1",
    url: "https://hooks.slack.com/services/T0/B0/x",
    events: ["incident.created", "incident.resolved"],
    enabled: true,
    failing: false,
    created_at: "2026-09-01T10:00:00Z",
    ...over,
  };
}

describe("urlProblem", () => {
  it("accepts an https URL to a public host", () => {
    expect(urlProblem("https://hooks.example.com/dlp")).toBeUndefined();
    expect(
      urlProblem("https://acme.atlassian.net/rest/webhooks/dlp"),
    ).toBeUndefined();
  });

  it("says nothing while the field is empty", () => {
    expect(urlProblem("")).toBeUndefined();
    expect(urlProblem("   ")).toBeUndefined();
  });

  it("refuses plain http and non-URLs with the board's copy", () => {
    expect(urlProblem("http://hooks.example.com/dlp")).toBe(
      "HTTPS only. Private IP ranges are refused.",
    );
    expect(urlProblem("hooks.example.com")).toBe(
      "HTTPS only. Private IP ranges are refused.",
    );
  });

  it("refuses private, loopback and link-local literals", () => {
    for (const host of [
      "10.0.0.4",
      "192.168.1.1",
      "172.16.0.9",
      "127.0.0.1",
      "169.254.169.254",
      "100.64.0.1",
      "localhost",
      "[::1]",
      "[fd00::1]",
    ]) {
      expect(urlProblem(`https://${host}/hook`), host).toBe(
        "HTTPS only. Private IP ranges are refused.",
      );
    }
  });

  it("refuses credentials in the URL", () => {
    expect(urlProblem("https://user:pw@hooks.example.com/")).toBe(
      "The URL must not carry credentials.",
    );
  });
});

describe("isPrivateHost", () => {
  it("leaves public addresses and hostnames alone", () => {
    expect(isPrivateHost("8.8.8.8")).toBe(false);
    expect(isPrivateHost("172.32.0.1")).toBe(false);
    expect(isPrivateHost("hooks.slack.com")).toBe(false);
  });
});

describe("canAddEndpoint", () => {
  it("needs a plausible https URL and at least one event", () => {
    expect(
      canAddEndpoint("https://hooks.example.com/dlp", ["incident.created"]),
    ).toBe(true);
    expect(canAddEndpoint("https://hooks.example.com/dlp", [])).toBe(false);
    expect(canAddEndpoint("https://", ["incident.created"])).toBe(false);
    expect(
      canAddEndpoint("http://hooks.example.com/dlp", ["incident.created"]),
    ).toBe(false);
    expect(canAddEndpoint("", ["incident.created"])).toBe(false);
  });
});

describe("deliveryStatus", () => {
  it("shows the status and timing for a delivered notice", () => {
    expect(deliveryStatus(delivery())).toEqual({
      label: "200 · 180 ms",
      tone: "good",
    });
  });

  it("shows the retry schedule while it runs", () => {
    expect(
      deliveryStatus(
        delivery({
          state: "retrying",
          status: 503,
          attempt: 3,
          duration_ms: 20,
        }),
      ),
    ).toEqual({ label: "503 · retry 3 of 5", tone: "critical" });
  });

  it("says error when the connection itself failed", () => {
    expect(
      deliveryStatus(
        delivery({ state: "retrying", status: undefined, attempt: 1 }),
      ),
    ).toEqual({ label: "error · retry 1 of 5", tone: "critical" });
  });

  it("marks a parked, a skipped and a queued notice", () => {
    expect(
      deliveryStatus(delivery({ state: "parked", status: 503, attempt: 5 })),
    ).toEqual({
      label: "503 · parked",
      tone: "critical",
    });
    expect(
      deliveryStatus(
        delivery({ state: "skipped", status: undefined, attempt: 0 }),
      ),
    ).toEqual({
      label: "skipped · paused",
      tone: "neutral",
    });
    expect(
      deliveryStatus(
        delivery({ state: "queued", status: undefined, attempt: 0 }),
      ),
    ).toEqual({
      label: "queued",
      tone: "info",
    });
  });
});

describe("canRetry", () => {
  it("offers Retry now only for failed, undelivered notices", () => {
    expect(canRetry(delivery({ state: "retrying" }))).toBe(true);
    expect(canRetry(delivery({ state: "parked" }))).toBe(true);
    expect(canRetry(delivery({ state: "delivered" }))).toBe(false);
    expect(canRetry(delivery({ state: "skipped" }))).toBe(false);
    expect(canRetry(delivery({ state: "queued" }))).toBe(false);
  });
});

describe("endpointStatus", () => {
  it("is Healthy, Failing or Paused, and a pause outranks a failure", () => {
    expect(endpointStatus(endpoint())).toEqual({
      label: "Healthy",
      tone: "good",
    });
    expect(endpointStatus(endpoint({ failing: true }))).toEqual({
      label: "Failing",
      tone: "critical",
    });
    expect(endpointStatus(endpoint({ enabled: false, failing: true }))).toEqual(
      {
        label: "Paused",
        tone: "neutral",
      },
    );
  });
});

describe("endpointSummary", () => {
  const relative = (iso: string) => (iso ? "4 min ago" : "");

  it("lists the events and the last delivery", () => {
    expect(
      endpointSummary(
        endpoint({
          last_delivery_at: "2026-10-01T10:00:00Z",
          last_status: 200,
        }),
        relative,
      ),
    ).toBe(
      "incident.created, incident.resolved · last delivery 4 min ago · 200",
    );
  });

  it("says all events when every event is subscribed", () => {
    expect(
      endpointSummary(endpoint({ events: [...WEBHOOK_EVENTS] }), relative),
    ).toBe("all events · last delivery none yet");
  });

  it("says paused for a paused endpoint", () => {
    expect(
      endpointSummary(
        endpoint({ enabled: false, last_delivery_at: "2026-10-01T10:00:00Z" }),
        relative,
      ),
    ).toBe("incident.created, incident.resolved · last delivery paused");
  });
});

describe("hostOf and eventDescription", () => {
  it("names a receiver by host", () => {
    expect(hostOf("https://acme.atlassian.net/rest/webhooks/dlp")).toBe(
      "acme.atlassian.net",
    );
    expect(hostOf("not a url")).toBe("not a url");
  });

  it("describes every event the chips offer", () => {
    for (const event of WEBHOOK_EVENTS) {
      expect(eventDescription(event)).not.toBe(event);
    }
    expect(eventDescription("something.else")).toBe("something.else");
  });
});
