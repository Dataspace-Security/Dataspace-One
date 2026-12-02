import { describe, expect, it } from "vitest";
import { networkProblem } from "./integrationsUi";

describe("networkProblem (INT-4)", () => {
  it("turns a Go DNS failure into a sentence that names the host", () => {
    expect(
      networkProblem(
        "Dial tcp: lookup siem.qa.invalid on 127.0.0.53:53: no such host",
      ),
    ).toBe(
      "The host name siem.qa.invalid could not be found. Check the address for a typo, and that this server can look it up.",
    );
    expect(
      networkProblem(
        "post https://x.invalid/hook: dial tcp: lookup x.invalid: no such host",
      ),
    ).toMatch(/^The host name x\.invalid could not be found/);
  });
  it("names a refused connection, a timeout and a certificate failure", () => {
    expect(
      networkProblem("dial tcp 10.0.0.5:6514: connect: connection refused"),
    ).toBe(
      "10.0.0.5:6514 refused the connection. Check the port, and that the receiver is listening.",
    );
    expect(networkProblem("dial tcp 10.0.0.5:6514: i/o timeout")).toMatch(
      /did not answer in time/,
    );
    expect(
      networkProblem(
        "tls: failed to verify certificate: x509: certificate signed by unknown authority",
      ),
    ).toBe(
      "The receiver's certificate could not be verified: certificate signed by unknown authority.",
    );
  });
  it("leaves anything else as it is", () => {
    expect(networkProblem("The receiver answered 401 Unauthorized.")).toBe(
      "The receiver answered 401 Unauthorized.",
    );
    expect(networkProblem(undefined)).toBe("");
  });
});
