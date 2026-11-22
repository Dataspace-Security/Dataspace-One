import { describe, expect, it } from "vitest";
import { crc32, zipOneFile } from "./zip";

describe("zipOneFile", () => {
  it("computes the standard CRC-32", () => {
    expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  });

  // macOS will only run the installer if the execute bit survives; Archive
  // Utility takes it from the central directory's external attributes when the
  // entry says it was made on Unix.
  it("stores one file with its Unix mode and a valid directory", () => {
    const body = new TextEncoder().encode("#!/bin/sh\necho hi\n");
    const zip = zipOneFile("Install-DSS-ONE.command", body, 0o755);
    const v = new DataView(zip.buffer);

    expect(v.getUint32(0, true)).toBe(0x04034b50);
    expect(v.getUint16(8, true)).toBe(0); // stored
    const nameLen = v.getUint16(26, true);
    expect(new TextDecoder().decode(zip.slice(30, 30 + nameLen))).toBe(
      "Install-DSS-ONE.command",
    );
    expect(zip.slice(30 + nameLen, 30 + nameLen + body.length)).toEqual(body);
    expect(v.getUint32(14, true)).toBe(crc32(body));

    const end = zip.length - 22;
    expect(v.getUint32(end, true)).toBe(0x06054b50);
    expect(v.getUint16(end + 10, true)).toBe(1);
    const cd = v.getUint32(end + 16, true);
    expect(v.getUint32(cd, true)).toBe(0x02014b50);
    expect(v.getUint16(cd + 4, true) >> 8).toBe(3); // made on Unix
    expect(v.getUint32(cd + 38, true) >>> 16).toBe(0o100755);
    expect(v.getUint32(cd + 16, true)).toBe(crc32(body));
  });
});
