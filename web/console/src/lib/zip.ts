/**
 * A zip of one uncompressed file, with Unix permissions.
 *
 * It exists for the macOS installer download: a browser saves a download
 * without its execute bit, and macOS refuses to run a `.command` file that lacks
 * it. Inside a zip the mode survives, because Archive Utility applies the Unix
 * mode a zip records. One file, stored, no library.
 */

let crcTable: Uint32Array | undefined;

/** CRC-32 (IEEE), as zip records it. */
export function crc32(data: Uint8Array): number {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff]! ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** Zips `content` as `name` with Unix permissions `mode` (e.g. 0o755). */
export function zipOneFile(
  name: string,
  content: Uint8Array,
  mode: number,
  when: Date = new Date(),
): Uint8Array<ArrayBuffer> {
  const enc = new TextEncoder();
  const fileName = enc.encode(name);
  const crc = crc32(content);
  const size = content.length;
  const dosTime =
    (when.getHours() << 11) |
    (when.getMinutes() << 5) |
    Math.floor(when.getSeconds() / 2);
  const dosDate =
    ((Math.max(1980, when.getFullYear()) - 1980) << 9) |
    ((when.getMonth() + 1) << 5) |
    when.getDate();

  const local = new DataView(new ArrayBuffer(30));
  local.setUint32(0, 0x04034b50, true); // local file header
  local.setUint16(4, 20, true); // version needed: 2.0
  local.setUint16(6, 0x0800, true); // flags: name is UTF-8
  local.setUint16(8, 0, true); // method: stored
  local.setUint16(10, dosTime, true);
  local.setUint16(12, dosDate, true);
  local.setUint32(14, crc, true);
  local.setUint32(18, size, true);
  local.setUint32(22, size, true);
  local.setUint16(26, fileName.length, true);
  local.setUint16(28, 0, true); // extra field length

  const central = new DataView(new ArrayBuffer(46));
  central.setUint32(0, 0x02014b50, true); // central directory header
  central.setUint16(4, (3 << 8) | 20, true); // made by: Unix, 2.0
  central.setUint16(6, 20, true);
  central.setUint16(8, 0x0800, true);
  central.setUint16(10, 0, true);
  central.setUint16(12, dosTime, true);
  central.setUint16(14, dosDate, true);
  central.setUint32(16, crc, true);
  central.setUint32(20, size, true);
  central.setUint32(24, size, true);
  central.setUint16(28, fileName.length, true);
  central.setUint16(30, 0, true); // extra
  central.setUint16(32, 0, true); // comment
  central.setUint16(34, 0, true); // disk
  central.setUint16(36, 0, true); // internal attributes
  central.setUint32(38, ((0o100000 | mode) << 16) >>> 0, true); // regular file + mode
  central.setUint32(42, 0, true); // offset of the local header

  const localSize = 30 + fileName.length + size;
  const centralSize = 46 + fileName.length;
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); // end of central directory
  end.setUint16(8, 1, true); // entries on this disk
  end.setUint16(10, 1, true); // entries
  end.setUint32(12, centralSize, true);
  end.setUint32(16, localSize, true);

  const out = new Uint8Array(localSize + centralSize + 22);
  let at = 0;
  for (const part of [
    new Uint8Array(local.buffer),
    fileName,
    content,
    new Uint8Array(central.buffer),
    fileName,
    new Uint8Array(end.buffer),
  ]) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
