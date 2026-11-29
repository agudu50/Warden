/**
 * Minimal in-memory ZIP reader (stored + deflate entries) for dashboard
 * uploads. Nothing is written to disk.
 *
 * Defenses: entry-count, per-entry and total uncompressed-size limits enforced
 * during decompression (zip bombs), encrypted and ZIP64 archives rejected,
 * and only entries the scanner can use are decompressed.
 */
import { inflateRawSync } from 'node:zlib';

export const ZIP_LIMITS = Object.freeze({ maxEntries: 20000, maxEntryBytes: 2 * 1024 * 1024, maxTotalBytes: 64 * 1024 * 1024 });

export class ZipError extends Error {}

const EOCD = 0x06054b50;
const CDH = 0x02014b50;
const LFH = 0x04034b50;

function findEocd(buf) {
  const min = Math.max(0, buf.length - 0xffff - 22);
  for (let i = buf.length - 22; i >= min; i--) {
    if (buf.readUInt32LE(i) === EOCD) return i;
  }
  throw new ZipError('not a zip file (no end-of-central-directory record)');
}

/**
 * @param {Buffer} buf
 * @param {{wanted?: (path: string) => boolean, limits?: Partial<typeof ZIP_LIMITS>}} [opts]
 * @returns {{files: {path: string, content: string}[], skipped: {file: string, reason: string}[]}}
 */
export function readZip(buf, { wanted = () => true, limits = {} } = {}) {
  const L = { ...ZIP_LIMITS, ...limits };
  if (buf.length < 22) throw new ZipError('not a zip file (too small)');
  const eocd = findEocd(buf);
  const count = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) throw new ZipError('ZIP64 archives are not supported');
  if (count > L.maxEntries) throw new ZipError(`too many entries (${count} > ${L.maxEntries})`);
  if (cdOffset + cdSize > buf.length) throw new ZipError('corrupt zip (central directory out of range)');

  const files = [];
  const skipped = [];
  let total = 0;
  let p = cdOffset;
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== CDH) throw new ZipError('corrupt zip (bad central directory entry)');
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString(flags & 0x800 ? 'utf8' : 'latin1', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;

    if (name.endsWith('/')) continue; // directory
    if (!wanted(name)) continue;
    if (flags & 0x1) {
      skipped.push({ file: name, reason: 'encrypted' });
      continue;
    }
    if (size > L.maxEntryBytes) {
      skipped.push({ file: name, reason: `larger than ${L.maxEntryBytes} bytes` });
      continue;
    }
    if (total + size > L.maxTotalBytes) throw new ZipError(`archive expands beyond ${L.maxTotalBytes} bytes`);

    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== LFH) throw new ZipError(`corrupt zip (bad local header for ${name})`);
    const start = localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    if (start + compSize > buf.length) throw new ZipError(`corrupt zip (data out of range for ${name})`);
    const data = buf.subarray(start, start + compSize);

    let out;
    if (method === 0) {
      out = data;
    } else if (method === 8) {
      try {
        // maxOutputLength stops a lying size header from expanding unbounded.
        out = inflateRawSync(data, { maxOutputLength: Math.min(L.maxEntryBytes, size) + 1 });
      } catch (err) {
        skipped.push({ file: name, reason: err.code === 'ERR_BUFFER_TOO_LARGE' ? 'expands beyond its declared size' : 'could not decompress' });
        continue;
      }
    } else {
      skipped.push({ file: name, reason: `unsupported compression method ${method}` });
      continue;
    }
    if (out.length !== size) {
      skipped.push({ file: name, reason: 'size does not match the zip header' });
      continue;
    }
    total += out.length;
    files.push({ path: name, content: out.toString('utf8') });
  }
  return { files, skipped };
}
