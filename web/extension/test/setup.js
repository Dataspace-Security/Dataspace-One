/**
 * The browser APIs the extension needs and the test environment lacks.
 *
 * Two kinds of thing are stubbed here and they are worth telling apart.
 *
 * `chrome.*` is stubbed because it does not exist outside an extension host.
 * Every test drives it explicitly, so what the extension asks the agent -- and
 * what it does with the answer -- is the thing under test rather than something
 * assumed.
 *
 * `DataTransfer`, `File` and `Blob.slice().arrayBuffer()` are *not* stubbed:
 * happy-dom implements all of them, including the type check that made the
 * first version of this harness fail. An earlier comment here claimed
 * otherwise and was wrong.
 *
 * What is still weaker than a browser is `input.files`, which happy-dom makes
 * read-only. Each test defines it per element, so the assignment the extension
 * performs is against a property descriptor rather than the real setter. A
 * green run is not proof that Chrome accepts it.
 */

import { vi } from "vitest";

// Loaded before content.js the way the manifest lists them: these attach
// globalThis.dlpAccount and globalThis.dlpExplain, which content.js reads.
import "../account.js";
import "../report.js";
import "../explain.js";
import "../exceptions.js";
import "../mail.js";

/** installChrome puts a fresh, inspectable chrome stub on globalThis. */
export function installChrome({ answer } = {}) {
  const sent = [];
  const listeners = [];

  const chrome = {
    runtime: {
      lastError: undefined,
      getManifest: () => ({ version: "1.0.0" }),
      sendMessage: vi.fn((msg, cb) => {
        sent.push(msg);
        // Asynchronous, like the real thing. A synchronous stub would let a
        // handler that forgot to await appear to work.
        queueMicrotask(() =>
          cb(typeof answer === "function" ? answer(msg) : answer),
        );
      }),
      onMessage: {
        addListener: (fn) => listeners.push(fn),
      },
    },
  };

  globalThis.chrome = chrome;
  return {
    chrome,
    sent,
    /** deliver invokes the content script's own onMessage listeners. */
    deliver: (msg) => listeners.forEach((fn) => fn(msg)),
  };
}

/**
 * A real File. It has to be a real one: DataTransferItemList.add type-checks
 * its argument, and a plain object shaped like a File throws there -- which is
 * how this harness found that the extension lost the attachment silently when
 * anything in that loop threw.
 */
export function makeFile(name, text) {
  return new File([new Blob([text])], name, { type: "text/csv" });
}

/**
 * flush lets queued work settle.
 *
 * Macrotask turns, not microtask chains: the file path awaits an arrayBuffer
 * and then a sendMessage per file, and a fixed number of `.then` hops drains
 * only as far as it happens to reach -- which made a two-file test look like
 * the loop stopped after one.
 */
export async function flush(turns = 12) {
  for (let i = 0; i < turns; i++) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

/**
 * The content script registers document-level listeners at import, and the test
 * environment shares one document across a file. Importing it per test would
 * stack a second set of listeners on the same document and every event would be
 * handled twice -- which is exactly what happened on the first run here, and
 * read as a recursion bug in the extension until the harness was ruled out.
 *
 * So it is imported once. Each test varies the agent's answer instead, which is
 * also closer to the truth: a page has one content script, not one per action.
 */
let answerFn = () => ({ allow: true, reason: "allowed" });

export function setAnswer(next) {
  answerFn = typeof next === "function" ? next : () => next;
}

export const sent = [];
const messageListeners = [];

export function resetSent() {
  sent.length = 0;
}

export function deliver(msg) {
  messageListeners.forEach((fn) => fn(msg));
}

export function installSharedChrome() {
  globalThis.chrome = {
    runtime: {
      lastError: undefined,
      getManifest: () => ({ version: "1.0.0" }),
      sendMessage: (msg, cb) => {
        sent.push(msg);
        queueMicrotask(() => cb(answerFn(msg)));
      },
      onMessage: { addListener: (fn) => messageListeners.push(fn) },
    },
  };
}
