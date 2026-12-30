import { aesCfbDecryptRaw, b64decodeAny, toUtf8Strict } from './cryptoUtils.js';
import { tryCompress } from './generic.js';

export const OUTER_KEY = Buffer.from('$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd', 'ascii');
export const INNER_KEY = Buffer.from('F)J@NcRfUjXn2r4u7x!A%D*G', 'ascii');
export const IV = Buffer.from('232e39185523184a5723586242200e05', 'hex');

export class DarkError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DarkError';
  }
}

class MsgpackReader {
  private i = 0;
  constructor(private d: Buffer) {}

  private take(n: number): Buffer {
    if (this.i + n > this.d.length) throw new DarkError('msgpack مقصوص');
    const chunk = this.d.subarray(this.i, this.i + n);
    this.i += n;
    return chunk;
  }

  private byte(): number {
    return this.take(1)[0];
  }

  unpack(): any {
    const b = this.byte();
    if (b <= 0x7f) return b;
    if (b >= 0xe0) return b - 0x100;
    if (b >= 0x80 && b <= 0x8f) {
      const obj: Record<string, any> = {};
      const n = b & 0x0f;
      for (let i = 0; i < n; i++) {
        const k = this.unpack();
        const v = this.unpack();
        obj[Buffer.isBuffer(k) ? k.toString('utf8') : String(k)] = v;
      }
      return obj;
    }
    if (b >= 0x90 && b <= 0x9f) {
      const arr: any[] = [];
      const n = b & 0x0f;
      for (let i = 0; i < n; i++) arr.push(this.unpack());
      return arr;
    }
    if (b >= 0xa0 && b <= 0xbf) {
      return this.take(b & 0x1f).toString('utf8');
    }
    if (b === 0xc0) return null;
    if (b === 0xc2) return false;
    if (b === 0xc3) return true;
    if (b === 0xc4) return this.take(this.byte());
    if (b === 0xc5) return this.take(this.take(2).readUInt16BE(0));
    if (b === 0xc6) return this.take(this.take(4).readUInt32BE(0));
    if (b === 0xca) return this.take(4).readFloatBE(0);
    if (b === 0xcb) return this.take(8).readDoubleBE(0);
    if (b === 0xcc) return this.byte();
    if (b === 0xcd) return this.take(2).readUInt16BE(0);
    if (b === 0xce) return this.take(4).readUInt32BE(0);
    if (b === 0xcf) {
      const val = this.take(8).readBigUInt64BE(0);
      return val <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(val) : val.toString();
    }
    if (b === 0xd0) return this.take(1).readInt8(0);
    if (b === 0xd1) return this.take(2).readInt16BE(0);
    if (b === 0xd2) return this.take(4).readInt32BE(0);
    if (b === 0xd3) {
      const val = this.take(8).readBigInt64BE(0);
      return val >= BigInt(Number.MIN_SAFE_INTEGER) && val <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(val)
        : val.toString();
    }
    if (b === 0xd9) return this.take(this.byte()).toString('utf8');
    if (b === 0xda) return this.take(this.take(2).readUInt16BE(0)).toString('utf8');
    if (b === 0xdb) return this.take(this.take(4).readUInt32BE(0)).toString('utf8');
    if (b === 0xdc) {
      const n = this.take(2).readUInt16BE(0);
      const arr: any[] = [];
      for (let i = 0; i < n; i++) arr.push(this.unpack());
      return arr;
    }
    if (b === 0xdd) {
      const n = this.take(4).readUInt32BE(0);
      const arr: any[] = [];
      for (let i = 0; i < n; i++) arr.push(this.unpack());
      return arr;
    }
    if (b === 0xde) {
      const n = this.take(2).readUInt16BE(0);
      const obj: Record<string, any> = {};
      for (let i = 0; i < n; i++) {
        const k = this.unpack();
        const v = this.unpack();
        obj[Buffer.isBuffer(k) ? k.toString('utf8') : String(k)] = v;
      }
      return obj;
    }
    if (b === 0xdf) {
      const n = this.take(4).readUInt32BE(0);
      const obj: Record<string, any> = {};
      for (let i = 0; i < n; i++) {
        const k = this.unpack();
        const v = this.unpack();
        obj[Buffer.isBuffer(k) ? k.toString('utf8') : String(k)] = v;
      }
      return obj;
    }
    if (b >= 0xd4 && b <= 0xd8) {
      const len = 1 << (b - 0xd4); // 1, 2, 4, 8, 16
      const extType = this.take(1).readInt8(0);
      const extData = this.take(len);
      if (extType === -1) {
        if (len === 4) {
          return new Date(extData.readUInt32BE(0) * 1000).toISOString();
        }
        if (len === 8) {
          const val = extData.readBigUInt64BE(0);
          const nsec = Number(val >> 34n);
          const sec = Number(val & 0x3ffffffffn);
          return new Date(sec * 1000 + Math.floor(nsec / 1e6)).toISOString();
        }
      }
      return extData;
    }
    if (b === 0xc7 || b === 0xc8 || b === 0xc9) {
      const len =
        b === 0xc7
          ? this.byte()
          : b === 0xc8
          ? this.take(2).readUInt16BE(0)
          : this.take(4).readUInt32BE(0);
      const extType = this.take(1).readInt8(0);
      const extData = this.take(len);
      if (extType === -1 && len === 12) {
        const nsec = extData.readUInt32BE(0);
        const sec = Number(extData.readBigInt64BE(4));
        return new Date(sec * 1000 + Math.floor(nsec / 1e6)).toISOString();
      }
      return extData;
    }
    throw new DarkError(`نوع msgpack غير مدعوم: 0x${b.toString(16).padStart(2, '0')}`);
  }
}

export function msgpackUnpack(data: Buffer): any {
  return new MsgpackReader(data).unpack();
}

const ZERO_IV = Buffer.alloc(16, 0);

function tryParseJsonText(text: string, depth = 0): any {
  if (depth > 2) return undefined;
  const clean = text.replace(/^\uFEFF/, '').replace(/\0+$/, '').trim();
  if (!clean) return undefined;

  const attempt = (s: string): any => {
    try {
      const parsed = JSON.parse(s);
      if (typeof parsed === 'string') {
        return tryParseJsonText(parsed, depth + 1);
      }
      return parsed;
    } catch {
      // Try removing trailing commas before } or ]
      const fixed = s.replace(/,(\s*[}\]])/g, '$1');
      if (fixed !== s) {
        try {
          const parsed = JSON.parse(fixed);
          if (typeof parsed === 'string') return tryParseJsonText(parsed, depth + 1);
          return parsed;
        } catch {
          return undefined;
        }
      }
      return undefined;
    }
  };

  if (clean.startsWith('{') || clean.startsWith('[') || clean.startsWith('"')) {
    const parsed = attempt(clean);
    if (parsed !== undefined) return parsed;
  }
  const start = clean.indexOf('{');
  const end = clean.lastIndexOf('}');
  if (start >= 0 && end > start) {
    return attempt(clean.slice(start, end + 1));
  }
  return undefined;
}

function tryUnpackObject(buf: Buffer): any {
  if (!buf.length) return null;
  try {
    const unpacked = msgpackUnpack(buf);
    if (unpacked && typeof unpacked === 'object' && !Array.isArray(unpacked)) {
      return unpacked;
    }
  } catch {
    // fallback to JSON below
  }
  try {
    const text = toUtf8Strict(buf);
    const parsed = tryParseJsonText(text);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // not UTF-8 JSON
  }
  return null;
}

function toByteBuffer(val: any): Buffer | null {
  if (Buffer.isBuffer(val)) return val.length ? val : null;
  if (Array.isArray(val) && val.length && val.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    return Buffer.from(val);
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (trimmed.length >= 8 && /^[A-Za-z0-9+/=_\-\s]+$/.test(trimmed)) {
      try {
        const b = b64decodeAny(trimmed);
        return b.length ? b : null;
      } catch {
        return null;
      }
    }
  }
  return null;
}

function bytesToValue(value: Buffer): any {
  if (!value.length) return '';
  const candidates: Buffer[] = [value];
  // Some Dark Tunnel fields include trailing zero padding
  let trimmedEnd = value.length;
  while (trimmedEnd > 0 && value[trimmedEnd - 1] === 0) trimmedEnd--;
  if (trimmedEnd > 0 && trimmedEnd < value.length) {
    candidates.push(value.subarray(0, trimmedEnd));
  }
  for (const buf of candidates) {
    let text: string | null = null;
    try {
      text = toUtf8Strict(buf);
    } catch {
      text = null;
    }
    if (text === null) continue;
    const stripped = text.replace(/^\uFEFF/, '').trim();
    if (stripped.startsWith('{') || stripped.startsWith('[')) {
      const parsed = tryParseJsonText(stripped);
      if (parsed !== undefined) return parsed;
    }
    let printable = true;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (!(code > 31 || code === 10 || code === 13 || code === 9)) {
        printable = false;
        break;
      }
    }
    if (printable) return text;
  }
  return 'hex:' + value.toString('hex');
}

function decryptBlob(blob: Buffer, key: Buffer, iv: Buffer = IV): Buffer {
  return aesCfbDecryptRaw(blob, key, iv);
}

function isEmptyVal(val: any): boolean {
  if (val === null || val === undefined || val === '') return true;
  if (typeof val === 'string' && !val.trim()) return true;
  return false;
}

function mergeDecoded(existing: any, incoming: any): any {
  if (
    existing &&
    incoming &&
    typeof existing === 'object' &&
    typeof incoming === 'object' &&
    !Array.isArray(existing) &&
    !Array.isArray(incoming)
  ) {
    const merged: Record<string, any> = { ...existing };
    for (const [k, v] of Object.entries(incoming)) {
      if (!isEmptyVal(v) || !(k in merged)) {
        merged[k] = mergeDecoded(merged[k], v);
      }
    }
    return merged;
  }
  return !isEmptyVal(incoming) ? incoming : existing;
}

function decryptInnerFields(value: any): any {
  if (Array.isArray(value)) return value.map(decryptInnerFields);
  if (Buffer.isBuffer(value)) return bytesToValue(value);
  if (value && typeof value === 'object') {
    const out: Record<string, any> = {};
    const entries = Object.entries(value);
    // Process plaintext keys first so Encrypted* values always take precedence and merge cleanly
    for (const [k, v] of entries) {
      const isEncKey = k.startsWith('Encrypted') && k.length > 'Encrypted'.length && toByteBuffer(v) !== null;
      if (!isEncKey) {
        out[k] = decryptInnerFields(v);
      }
    }
    for (const [k, v] of entries) {
      if (!(k.startsWith('Encrypted') && k.length > 'Encrypted'.length)) continue;
      const encBuf = toByteBuffer(v);
      if (!encBuf) continue;
      const targetKey = k.slice('Encrypted'.length);
      const decoded = decryptInnerFields(bytesToValue(decryptBlob(encBuf, INNER_KEY)));
      if (targetKey in out) {
        out[targetKey] = mergeDecoded(out[targetKey], decoded);
      } else {
        out[targetKey] = decoded;
      }
    }
    return out;
  }
  return value;
}

const RENAME_MAP: Record<string, string> = {
  V2RayConfig: 'v2rayConfig',
  SshConfig: 'sshConfig',
  InjectConfig: 'injectConfig',
  DnsttDnsHost: 'dnsttUdpDnsHost',
  DnsttDnsPort: 'dnsttUdpDnsPort',
  DnsttPubkey: 'dnsttPublicKey',
};

function toCamel(value: any): any {
  if (Array.isArray(value)) return value.map(toCamel);
  if (value && typeof value === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value)) {
      const newKey = k ? RENAME_MAP[k] ?? k[0].toLowerCase() + k.slice(1) : k;
      out[newKey] = toCamel(v);
    }
    return out;
  }
  return value;
}

function safeDecodeUri(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function extractDarkTunnelUri(text: string): string | null {
  let normalized = text;
  if (/darktunnel%3a%2f%2f/i.test(normalized)) {
    normalized = safeDecodeUri(normalized);
  }
  if (/darktunnel:\\\/\\\//i.test(normalized)) {
    normalized = normalized.replace(/\\\//g, '/');
  }
  const idx = normalized.toLowerCase().indexOf('darktunnel://');
  if (idx < 0) return null;
  let rest = normalized.slice(idx + 'darktunnel://'.length);
  const hashIdx = rest.indexOf('#');
  if (hashIdx >= 0) rest = rest.slice(0, hashIdx);
  if (rest.includes('%')) rest = safeDecodeUri(rest);
  // Allow line-wrapped base64 payloads inside files
  rest = rest.replace(/[\r\n\t ]+/g, '');
  // Stop at first non-base64 character if trailing caption/quote follows
  const m = /^[A-Za-z0-9+/=_-]+/.exec(rest);
  return m ? m[0] : null;
}

function findEncryptedLockedConfig(config: Record<string, any>): { owner: Record<string, any>; key: string; value: any } | null {
  const candidates: Record<string, any>[] = [config];
  for (const nestedKey of ['config', 'data', 'lockedConfig']) {
    const nested = config[nestedKey];
    if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
      candidates.push(nested);
    }
  }
  for (const owner of candidates) {
    for (const k of Object.keys(owner)) {
      const low = k.toLowerCase();
      if ((low === 'encryptedlockedconfig' || low === 'encryptedconfig') && owner[k]) {
        return { owner, key: k, value: owner[k] };
      }
    }
  }
  return null;
}

function isDarkContainerObject(obj: any): boolean {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  return Object.keys(obj).some((k) =>
    /^(lockedappconfig|encryptedlockedconfig|encryptedconfig|sshconfig|v2rayconfig|injectconfig|dnstt|encryptedsshconfig|encryptedv2rayconfig)/i.test(
      k
    )
  );
}

function tryUnpackOuterWithVariants(blob: Buffer): any {
  const tries: Array<() => Buffer> = [
    () => decryptBlob(blob, OUTER_KEY, IV),
    () => decryptBlob(blob, INNER_KEY, IV),
    () => decryptBlob(blob, OUTER_KEY, ZERO_IV),
    () => decryptBlob(blob, INNER_KEY, ZERO_IV),
    () => blob,
  ];
  if (blob.length > 16) {
    const headIv = blob.subarray(0, 16);
    const body = blob.subarray(16);
    tries.push(() => decryptBlob(body, OUTER_KEY, headIv));
    tries.push(() => decryptBlob(body, INNER_KEY, headIv));
  }
  for (const getBuf of tries) {
    try {
      const obj = tryUnpackObject(getBuf());
      if (obj) return obj;
    } catch {
      continue;
    }
  }
  return null;
}

function unpackLockedOuter(blob: Buffer, baseConfig: Record<string, any>, depth = 0): Record<string, any> {
  if (depth > 3) {
    throw new DarkError('تجاوز الحد الأقصى لطبقات فك Dark Tunnel');
  }
  const outer = tryUnpackOuterWithVariants(blob);
  if (!outer) {
    throw new DarkError('تعذّر فك الحاوية الخارجية لملف Dark Tunnel');
  }

  const lockedAppKey = Object.keys(outer).find((k) => k.toLowerCase() === 'lockedappconfig');
  const lockedApp = lockedAppKey ? outer[lockedAppKey] ?? {} : {};
  const innerKey = Object.keys(outer).find((k) => k.toLowerCase() === 'encryptedlockedconfig');
  const innerBuf = innerKey ? toByteBuffer(outer[innerKey]) : null;

  let inner: any = null;
  if (innerBuf) {
    // 1) Standard inner layer: AES-192-CFB (INNER_KEY, IV) -> msgpack/JSON inner config
    const decryptedInner = decryptBlob(innerBuf, INNER_KEY, IV);
    const unpackedInner = tryUnpackObject(decryptedInner);
    if (unpackedInner) {
      // If it's itself a nested { LockedAppConfig, EncryptedLockedConfig } container, unwrap recursively
      const hasNestedContainer = Object.keys(unpackedInner).some((k) => {
        const low = k.toLowerCase();
        return low === 'lockedappconfig' || low === 'encryptedlockedconfig';
      });
      if (hasNestedContainer) {
        return unpackLockedOuter(decryptedInner, baseConfig, depth + 1);
      }
      inner = decryptInnerFields(unpackedInner);
    } else {
      // 2) Some .dark files wrap an entire OUTER_KEY-encrypted container inside EncryptedLockedConfig
      const maybeNestedOuter = tryUnpackOuterWithVariants(innerBuf);
      if (maybeNestedOuter && isDarkContainerObject(maybeNestedOuter)) {
        const hasNestedWrapper = Object.keys(maybeNestedOuter).some((k) => {
          const low = k.toLowerCase();
          return low === 'lockedappconfig' || low === 'encryptedlockedconfig';
        });
        if (hasNestedWrapper && depth < 3) {
          return unpackLockedOuter(innerBuf, baseConfig, depth + 1);
        }
        inner = decryptInnerFields(maybeNestedOuter);
      } else {
        inner = decryptInnerFields(bytesToValue(decryptedInner));
      }
    }
  } else {
    // Some variants put Encrypted* fields directly on outer
    const decOuter = decryptInnerFields(outer);
    const hasInnerData = Object.keys(outer).some(
      (k) => k.startsWith('Encrypted') && k !== innerKey
    );
    if (hasInnerData) inner = decOuter;
    else if (!lockedAppKey) inner = decOuter;
  }

  return {
    format: 'dark',
    protection: 'locked-config',
    config: toCamel(baseConfig),
    decryptedLockedConfig: {
      LockedAppConfig: decryptInnerFields(lockedApp),
      DecryptedInnerConfig: inner,
    },
  };
}

function decodeTextBuffer(data: Buffer): string | null {
  if (data.length >= 2 && data[0] === 0xff && data[1] === 0xfe) {
    try {
      return new TextDecoder('utf-16le', { fatal: true }).decode(data.subarray(2));
    } catch {
      return null;
    }
  }
  if (data.length >= 2 && data[0] === 0xfe && data[1] === 0xff) {
    try {
      return new TextDecoder('utf-16be', { fatal: true }).decode(data.subarray(2));
    } catch {
      return null;
    }
  }
  try {
    return toUtf8Strict(data);
  } catch {
    return null;
  }
}

function formatSignatureHint(data: Buffer, text: string | null): string {
  const headHex = data.subarray(0, 8).toString('hex');
  if (text === null) return `${data.length} بايت، ثنائي، head=${headHex}`;
  const sample = text.replace(/^\uFEFF/, '').trim();
  let kind = 'text';
  if (/darktunnel/i.test(sample)) kind = 'darktunnel-uri';
  else if (sample.startsWith('{') || sample.startsWith('[')) kind = 'json';
  else if (/^[A-Za-z0-9+/=_\-\r\n]+$/.test(sample)) kind = 'base64';
  else if (/^[0-9a-fA-F\r\n ]+$/.test(sample)) kind = 'hex';
  return `${data.length} بايت، ${kind}، head=${headHex}`;
}

function tryDecodeDarkObject(obj: Record<string, any>): Record<string, any> | null {
  const encEntry = findEncryptedLockedConfig(obj);
  if (encEntry) {
    delete encEntry.owner[encEntry.key];
    const blob = toByteBuffer(encEntry.value);
    if (!blob) {
      throw new DarkError('حقل encryptedLockedConfig غير صالح');
    }
    return unpackLockedOuter(blob, obj);
  }
  if (isDarkContainerObject(obj)) {
    // Handle unwrapped outer/inner container objects
    const hasEncFields = Object.keys(obj).some((k) => k.startsWith('Encrypted'));
    if (hasEncFields) {
      return {
        format: 'dark',
        protection: 'locked-config',
        config: {},
        decryptedLockedConfig: {
          LockedAppConfig: {},
          DecryptedInnerConfig: decryptInnerFields(obj),
        },
      };
    }
    return { format: 'dark', protection: 'none', config: toCamel(obj) };
  }
  if (!Object.keys(obj).length) return null;
  return { format: 'dark', protection: 'none', config: toCamel(obj) };
}

function tryDecodeBinaryDark(blob: Buffer, depth = 0): Record<string, any> | null {
  if (!blob.length || depth > 2) return null;
  // 0) Try gzip/zlib decompression (e.g., compressed payload inside darktunnel://)
  if (depth < 2) {
    const decomp = tryCompress(blob);
    if (decomp && !decomp.equals(blob)) {
      const res = tryDecodeBinaryDark(decomp, depth + 1);
      if (res) return res;
    }
  }
  // 1) Try JSON/msgpack directly or after AES-CFB (OUTER_KEY / INNER_KEY / static IV / zero IV / prepended IV)
  const direct = tryUnpackOuterWithVariants(blob);
  if (direct && isDarkContainerObject(direct)) {
    return unpackLockedOuter(blob, {});
  }
  // 2) Try UTF-8 text inside decoded binary (e.g., darktunnel:// URI or plain JSON)
  const text = decodeTextBuffer(blob);
  if (text !== null) {
    const cleaned = text.replace(/^\uFEFF/, '').replace(/\0+$/, '').trim();
    const uri = extractDarkTunnelUri(cleaned);
    if (uri) {
      const innerBuf = b64decodeAny(uri);
      const fromUri = tryDecodeBinaryDark(innerBuf, depth + 1);
      if (fromUri) return fromUri;
    }
    const parsed = tryParseJsonText(cleaned);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return tryDecodeDarkObject(parsed);
    }
    // 3) Nested base64 inside decoded text
    const compact = cleaned.replace(/[\r\n\t ]+/g, '');
    if (
      depth < 2 &&
      compact.length >= 16 &&
      compact !== blob.toString('utf8').replace(/[\r\n\t ]+/g, '') &&
      /^[A-Za-z0-9+/=_-]+$/.test(compact)
    ) {
      try {
        const sub = b64decodeAny(compact);
        if (sub.length >= 8 && !sub.equals(blob)) {
          return tryDecodeBinaryDark(sub, depth + 1);
        }
      } catch {
        // ignore
      }
    }
  }
  return null;
}

export function decrypt(data: Buffer): Record<string, any> {
  const text = decodeTextBuffer(data);

  if (text !== null) {
    const cleaned = text.replace(/^\uFEFF/, '').replace(/\0+$/, '').trim();

    // 1) darktunnel:// URI anywhere in text (including URL-encoded, JSON-escaped, or line-wrapped)
    const uriPayload = extractDarkTunnelUri(cleaned);
    if (uriPayload) {
      const decodedBuf = b64decodeAny(uriPayload);
      const res = tryDecodeBinaryDark(decodedBuf, 0);
      if (res) return res;
    }

    // 2) Direct JSON (including double-encoded JSON string or trailing commas)
    const parsed = tryParseJsonText(cleaned);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const res = tryDecodeDarkObject(parsed);
      if (res) return res;
    }

    // 3) URL-encoded text wrapping JSON or base64
    if (cleaned.includes('%')) {
      const unescaped = safeDecodeUri(cleaned);
      if (unescaped !== cleaned) {
        const p2 = tryParseJsonText(unescaped);
        if (p2 && typeof p2 === 'object' && !Array.isArray(p2)) {
          const res = tryDecodeDarkObject(p2);
          if (res) return res;
        }
      }
    }

    // 4) Standalone base64 payload (possibly quoted or wrapped on multiple lines)
    const unquoted = cleaned.replace(/^["']|["']$/g, '').replace(/[\r\n\t ]+/g, '');
    if (unquoted.length >= 16 && /^[A-Za-z0-9+/=_-]+$/.test(unquoted)) {
      try {
        const b64Buf = b64decodeAny(unquoted);
        const res = tryDecodeBinaryDark(b64Buf, 0);
        if (res) return res;
      } catch {
        // fall through
      }
    }
  } else {
    // Handle binary-prefixed files containing an embedded darktunnel:// URI
    const uriPayload = extractDarkTunnelUri(data.toString('latin1'));
    if (uriPayload) {
      const res = tryDecodeBinaryDark(b64decodeAny(uriPayload), 0);
      if (res) return res;
    }
  }

  // 5) Fallback for raw binary .dark files (direct AES-CFB / msgpack container)
  const binRes = tryDecodeBinaryDark(data, 0);
  if (binRes && binRes.protection === 'locked-config') return binRes;
  if (binRes && binRes.format === 'dark' && isDarkContainerObject(binRes.config)) return binRes;

  const hint = formatSignatureHint(data, text);
  if (text === null) {
    throw new DarkError(`الملف ليس نصًا أو حاوية Dark Tunnel معروفة (${hint})`);
  }
  throw new DarkError(`الملف ليس JSON صالحًا — ليس .dark (${hint})`);
}
