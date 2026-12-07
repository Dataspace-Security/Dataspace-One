/**
 * DLP-4: checks the service worker allowed because the agent was unreachable
 * are queued as minimal records and reported once the agent answers again
 * (background.js).
 */

import { afterEach, describe, expect, it, vi } from "vitest";

function installWorkerChrome(agent) {
  const store = {};
  const posted = [];
  let onMessage = null;
  const chrome = {
    runtime: {
      lastError: undefined,
      getManifest: () => ({ version: "1.0.0" }),
      onStartup: { addListener: () => {} },
      onInstalled: { addListener: () => {} },
      onMessage: { addListener: (fn) => (onMessage = fn) },
      connectNative: () => {
        const listeners = [];
        return {
          onMessage: { addListener: (fn) => listeners.push(fn) },
          onDisconnect: { addListener: () => {} },
          postMessage: (msg) => {
            posted.push(msg);
            const answer = agent(msg);
            queueMicrotask(() => listeners.forEach((fn) => fn(answer)));
          },
        };
      },
    },
    storage: {
      local: {
        get: async (key) => ({ [key]: store[key] }),
        set: async (obj) => Object.assign(store, obj),
      },
    },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
    tabs: { query: async () => [] },
  };
  globalThis.chrome = chrome;
  return {
    store,
    posted,
    check: (msg, url) =>
      new Promise((resolve) =>
        onMessage({ type: "dlp-check", ...msg }, { url }, resolve),
      ),
  };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

describe("missed checks", () => {
  afterEach(() => {
    delete globalThis.chrome;
    vi.resetModules();
  });

  it("queues a check the agent never saw and reports it when the agent is back", async () => {
    let up = false;
    const w = installWorkerChrome((msg) =>
      up
        ? { id: msg.id, allow: true, reason: "allowed" }
        : // What the native host answers when it cannot reach the agent.
          { id: msg.id, allow: true, reason: "unavailable" },
    );
    await import("../background.js?missed=" + Date.now());

    const first = await w.check(
      { kind: "upload", fileName: "secret.xlsx", content: "abc" },
      "https://drive.example.com/u/0",
    );
    expect(first.allow).toBe(true);
    await settle();
    expect(w.store.dlpMissed).toHaveLength(1);
    expect(w.store.dlpMissed[0]).toMatchObject({
      kind: "upload",
      host: "drive.example.com",
    });
    // Minimal: never the file name or content.
    expect(JSON.stringify(w.store.dlpMissed)).not.toContain("secret");

    up = true;
    await w.check({ kind: "paste", content: "x" }, "https://a.example.com/");
    await settle();
    await settle();
    const report = w.posted.find((m) => m.kind === "missed");
    expect(report).toBeTruthy();
    expect(report.missed).toHaveLength(1);
    expect(w.store.dlpMissed).toHaveLength(0);
  });
});
