import { describe, expect, it } from "vitest";
import {
  b64urlToBuffer,
  bufferToB64url,
  creationOptionsFromJSON,
  credentialToJSON,
  passkeyErrorMessage,
  requestOptionsFromJSON,
  type CredentialLike,
} from "./webauthn";

const bytes = (...b: number[]) => new Uint8Array(b).buffer;
const list = (buf: ArrayBuffer | BufferSource | undefined) =>
  Array.from(new Uint8Array(buf as ArrayBuffer));

describe("base64url", () => {
  it("round-trips every byte value, unpadded and URL-safe", () => {
    const all = new Uint8Array(256).map((_, i) => i);
    const text = bufferToB64url(all);
    expect(text).not.toMatch(/[+/=]/);
    expect(list(b64urlToBuffer(text))).toEqual(Array.from(all));
  });

  it("matches the known encodings, including the URL-safe characters", () => {
    expect(bufferToB64url(bytes(0xfb, 0xff))).toBe("-_8");
    expect(bufferToB64url(bytes(1, 2, 3, 4))).toBe("AQIDBA");
    expect(list(b64urlToBuffer("-_8"))).toEqual([0xfb, 0xff]);
    // A padded value from a stricter encoder still decodes.
    expect(list(b64urlToBuffer("AQIDBA=="))).toEqual([1, 2, 3, 4]);
  });

  it("reads a view at its own offset, not its whole buffer", () => {
    const view = new Uint8Array([9, 9, 1, 2, 9]).subarray(2, 4);
    expect(bufferToB64url(view)).toBe(bufferToB64url(bytes(1, 2)));
  });
});

describe("server options to the browser's", () => {
  const creation = {
    challenge: "AQID",
    rp: { id: "console.example", name: "DSS ONE" },
    user: { id: "BAUG", name: "meera@acme.in", displayName: "Meera" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    excludeCredentials: [
      { type: "public-key", id: "BwgJ", transports: ["internal"] },
    ],
    authenticatorSelection: { residentKey: "required" },
  };

  it("decodes the challenge, user id and excluded ids by hand", () => {
    const o = creationOptionsFromJSON(creation, undefined);
    expect(list(o.challenge)).toEqual([1, 2, 3]);
    expect(list(o.user.id)).toEqual([4, 5, 6]);
    expect(o.user.name).toBe("meera@acme.in");
    expect(list(o.excludeCredentials?.[0]?.id)).toEqual([7, 8, 9]);
    expect(o.excludeCredentials?.[0]?.transports).toEqual(["internal"]);
    expect(o.rp.id).toBe("console.example");
    expect(o.authenticatorSelection).toEqual({ residentKey: "required" });
  });

  it("uses the browser's parser when it has one, and falls back when it throws", () => {
    const native = {
      parseCreationOptionsFromJSON: () =>
        ({ marker: true }) as unknown as PublicKeyCredentialCreationOptions,
    };
    expect(creationOptionsFromJSON(creation, native)).toEqual({ marker: true });
    const broken = {
      parseCreationOptionsFromJSON: () => {
        throw new TypeError("unknown member");
      },
    };
    expect(list(creationOptionsFromJSON(creation, broken).challenge)).toEqual([
      1, 2, 3,
    ]);
  });

  it("decodes a request's challenge and allowed ids; discoverable has none", () => {
    const o = requestOptionsFromJSON(
      {
        challenge: "CgsM",
        rpId: "console.example",
        allowCredentials: [{ type: "public-key", id: "DQ4P" }],
        userVerification: "required",
      },
      undefined,
    );
    expect(list(o.challenge)).toEqual([10, 11, 12]);
    expect(list(o.allowCredentials?.[0]?.id)).toEqual([13, 14, 15]);
    expect(o.userVerification).toBe("required");
    const discoverable = requestOptionsFromJSON(
      { challenge: "CgsM" },
      undefined,
    );
    expect(discoverable.allowCredentials).toBeUndefined();
  });
});

describe("a credential to the server's JSON", () => {
  it("serialises an attestation with its transports", () => {
    const cred: CredentialLike = {
      id: "AQI",
      rawId: bytes(1, 2),
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: bytes(3),
        attestationObject: bytes(4, 5),
        getTransports: () => ["internal", "hybrid"],
      },
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
    };
    expect(credentialToJSON(cred, false)).toEqual({
      id: "AQI",
      rawId: "AQI",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: { credProps: { rk: true } },
      response: {
        clientDataJSON: "Aw",
        attestationObject: "BAU",
        transports: ["internal", "hybrid"],
      },
    });
  });

  it("serialises an assertion, with the user handle only when there is one", () => {
    const base: CredentialLike = {
      id: "AQI",
      rawId: bytes(1, 2),
      type: "public-key",
      response: {
        clientDataJSON: bytes(3),
        authenticatorData: bytes(6),
        signature: bytes(7),
        userHandle: bytes(8),
      },
    };
    const json = credentialToJSON(base, false);
    expect(json.response).toEqual({
      clientDataJSON: "Aw",
      authenticatorData: "Bg",
      signature: "Bw",
      userHandle: "CA",
    });
    expect(json.clientExtensionResults).toEqual({});
    expect("authenticatorAttachment" in json).toBe(false);
    const noHandle = credentialToJSON(
      { ...base, response: { ...base.response, userHandle: null } },
      false,
    );
    expect("userHandle" in noHandle.response).toBe(false);
  });

  it("prefers the browser's own toJSON", () => {
    const cred = {
      id: "x",
      rawId: bytes(1),
      type: "public-key",
      response: { clientDataJSON: bytes(1) },
      toJSON: () => ({ id: "native" }),
    };
    expect(credentialToJSON(cred).id).toBe("native");
  });
});

describe("passkey error wording", () => {
  it("names a cancelled prompt as such", () => {
    const err = new Error("The operation either timed out or was not allowed");
    err.name = "NotAllowedError";
    expect(passkeyErrorMessage(err)).toMatch(/cancelled or timed out/);
    expect(passkeyErrorMessage(new Error("boom"))).toBe("boom");
  });
});
