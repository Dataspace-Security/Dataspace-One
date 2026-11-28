// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      bundlePending: vi.fn().mockResolvedValue({
        scope: { name: "All devices", contents_recorded: true, pending: 2 },
        scopes: [],
        changes: [],
        policy_count: 1,
        classifier_count: 0,
        policies: {},
        can_publish: true,
      }),
      rolloutStatus: vi.fn().mockResolvedValue({
        rings: [],
        recent: [],
        enforcement: { disabled: false },
      }),
    },
  };
});

import { ReviewPublishSheet } from "./PolicyPublish";

afterEach(cleanup);

describe("ReviewPublishSheet change note", () => {
  it("is a textarea found by its label", async () => {
    render(
      <MemoryRouter>
        <ReviewPublishSheet
          groups={[]}
          bundles={[]}
          preview={undefined}
          previewBusy={true}
          previewError={undefined}
          onPreview={() => {}}
          onClose={() => {}}
          onPublished={() => {}}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    const note = await screen.findByLabelText("Change note (required)");
    expect(note.tagName).toBe("TEXTAREA");
    expect(note.id).not.toBe("");
  });
});
