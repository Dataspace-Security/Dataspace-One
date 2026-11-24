/**
 * Passkeys: the conversion between the server's JSON (go-webauthn's, every
 * binary field base64url) and the ArrayBuffers navigator.credentials wants.
 *
 * The browser's own PublicKeyCredential.parse*FromJSON and toJSON are used
 * where they exist; the manual paths below are for the browsers that do not
 * have them yet, and are what the tests hold to the same shape.
 */

/** Options as the server sends them, every binary field a base64url string. */
export interface CreationOptionsJSON {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: string; alg: number }[];
  timeout?: number;
  excludeCredentials?: CredentialDescriptorJSON[];
  authenticatorSelection?: Record<string, unknown>;
  attestation?: string;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface RequestOptionsJSON {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: CredentialDescriptorJSON[];
  userVerification?: string;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface CredentialDescriptorJSON {
  type: string;
  id: string;
  transports?: string[];
}

/** What the server takes back: the standard JSON form of a credential. */
export interface CredentialJSON {
  id: string;
  rawId: string;
  type: string;
  authenticatorAttachment?: string;
  clientExtensionResults: Record<string, unknown>;
  response:
    | {
        clientDataJSON: string;
        attestationObject: string;
        transports?: string[];
      }
    | {
        clientDataJSON: string;
        authenticatorData: string;
        signature: string;
        userHandle?: string;
      };
}

/** A server ceremony: an opaque handle and the options for the browser. */
export interface Ceremony<O> {
  ceremony: string;
  options: { publicKey: O };
}

export function bufferToB64url(data: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function b64urlToBuffer(value: string): ArrayBuffer {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function descriptors(
  list: CredentialDescriptorJSON[] | undefined,
): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((c) => ({
    ...c,
    type: c.type as PublicKeyCredentialType,
    id: b64urlToBuffer(c.id),
    transports: c.transports as AuthenticatorTransport[] | undefined,
  }));
}

/** The static parsers, where this browser has them. */
type Parsers = {
  parseCreationOptionsFromJSON?: (
    o: unknown,
  ) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (
    o: unknown,
  ) => PublicKeyCredentialRequestOptions;
};

function parsers(): Parsers | undefined {
  return typeof PublicKeyCredential === "undefined"
    ? undefined
    : (PublicKeyCredential as unknown as Parsers);
}

export function creationOptionsFromJSON(
  json: CreationOptionsJSON,
  native: Parsers | undefined = parsers(),
): PublicKeyCredentialCreationOptions {
  if (native?.parseCreationOptionsFromJSON) {
    try {
      return native.parseCreationOptionsFromJSON(json);
    } catch {
      // A field this browser's parser does not know; convert by hand.
    }
  }
  return {
    ...(json as unknown as PublicKeyCredentialCreationOptions),
    challenge: b64urlToBuffer(json.challenge),
    user: { ...json.user, id: b64urlToBuffer(json.user.id) },
    excludeCredentials: descriptors(json.excludeCredentials),
  };
}

export function requestOptionsFromJSON(
  json: RequestOptionsJSON,
  native: Parsers | undefined = parsers(),
): PublicKeyCredentialRequestOptions {
  if (native?.parseRequestOptionsFromJSON) {
    try {
      return native.parseRequestOptionsFromJSON(json);
    } catch {
      // As above.
    }
  }
  return {
    ...(json as unknown as PublicKeyCredentialRequestOptions),
    challenge: b64urlToBuffer(json.challenge),
    allowCredentials: descriptors(json.allowCredentials),
  };
}

/** The parts of a PublicKeyCredential this module reads. */
export interface CredentialLike {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  authenticatorAttachment?: string | null;
  response: {
    clientDataJSON: ArrayBuffer;
    attestationObject?: ArrayBuffer;
    getTransports?: () => string[];
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
  getClientExtensionResults?: () => unknown;
  toJSON?: () => unknown;
}

export function credentialToJSON(
  cred: CredentialLike,
  useNative = true,
): CredentialJSON {
  if (useNative && typeof cred.toJSON === "function") {
    try {
      return cred.toJSON() as CredentialJSON;
    } catch {
      // Some password managers' credentials throw here; serialise by hand.
    }
  }
  const r = cred.response;
  const base = {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    ...(cred.authenticatorAttachment
      ? { authenticatorAttachment: cred.authenticatorAttachment }
      : {}),
    clientExtensionResults: (cred.getClientExtensionResults?.() ??
      {}) as Record<string, unknown>,
  };
  if (r.attestationObject) {
    let transports: string[] | undefined;
    try {
      transports = r.getTransports?.();
    } catch {
      transports = undefined;
    }
    return {
      ...base,
      response: {
        clientDataJSON: bufferToB64url(r.clientDataJSON),
        attestationObject: bufferToB64url(r.attestationObject),
        ...(transports ? { transports } : {}),
      },
    };
  }
  return {
    ...base,
    response: {
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      authenticatorData: bufferToB64url(
        r.authenticatorData ?? new ArrayBuffer(0),
      ),
      signature: bufferToB64url(r.signature ?? new ArrayBuffer(0)),
      ...(r.userHandle ? { userHandle: bufferToB64url(r.userHandle) } : {}),
    },
  };
}

/** Whether this browser can do passkeys at all. */
export function webauthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    !!navigator.credentials
  );
}

/** Creates a passkey from the server's options and returns its JSON. */
export async function createPasskey(
  options: CreationOptionsJSON,
): Promise<CredentialJSON> {
  const cred = await navigator.credentials.create({
    publicKey: creationOptionsFromJSON(options),
  });
  if (!cred) throw new Error("No passkey was created.");
  return credentialToJSON(cred as unknown as CredentialLike);
}

/** Asks for an existing passkey and returns the signed assertion's JSON. */
export async function getPasskey(
  options: RequestOptionsJSON,
): Promise<CredentialJSON> {
  const cred = await navigator.credentials.get({
    publicKey: requestOptionsFromJSON(options),
  });
  if (!cred) throw new Error("No passkey was used.");
  return credentialToJSON(cred as unknown as CredentialLike);
}

/**
 * Words for a failed ceremony. The browser's own text for a cancelled
 * prompt ("The operation either timed out or was not allowed") reads like
 * a fault; most of the time the person simply closed the dialog.
 */
export function passkeyErrorMessage(err: unknown): string {
  if (err instanceof DOMException || (err as Error)?.name) {
    switch ((err as Error).name) {
      case "NotAllowedError":
        return "The passkey request was cancelled or timed out.";
      case "InvalidStateError":
        return "This device already holds a passkey for your account.";
      case "SecurityError":
        return "Passkeys are not available on this address.";
      case "NotSupportedError":
        return "This browser or device cannot use passkeys.";
    }
  }
  return err instanceof Error ? err.message : "The passkey did not work.";
}
