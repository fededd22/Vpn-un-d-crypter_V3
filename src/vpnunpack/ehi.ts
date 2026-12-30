import { argon2id } from '@noble/hashes/argon2.js';
import {
  aesCbcDecryptRaw,
  b64decodeAny,
  b64decodeWithAlphabet,
  isValidHex,
  sha256,
  toUtf8Strict,
  xchacha20poly1305Decrypt,
  xxteaDecrypt,
} from './cryptoUtils.js';

export const L1_KEY = Buffer.from(
  '7e1210f7aab956f7a668bda6e57feddb7f84ad840aef8d27b1b969959be3ab6c',
  'hex'
);
export const L2_KEY = Buffer.from('b2bc617c32d8b9eb1943a5ffa8051eea', 'hex');
export const XXTEA_KEY = Buffer.from('null=V5kU5+FFrY\x00', 'ascii');
export const DEFAULT_SALT = 'EVZJNI';
export const MSG_XOR_KEY = Buffer.from('EHIMSG', 'ascii');
export const EHI_ALPHABET =
  'RkLC2QaVMPYgGJW/A4f7qzDb9e+t6Hr0Zp8OlNyjuxKcTw1o5EIimhBn3UvdSFXs';

export const OUTER_IVS: Array<[string, string]> = [
  ['bypass', '221d572349555f1d112133236b1f4a3f'],
  ['bypass', '5543494c53443e3f4a6a4539384e776a'],
  ['bypass', '374c2541575e4d531a3c327b75431e5f'],
  ['locked', '2c5d1147bbad422b3b334d4d235f1a53'],
  ['locked', '522b01433a5e8b2fc7549e1ad368e541'],
  ['locked', '337a1035aaedf3458ca167e92d74b839'],
];

const FIELD_AES_KEY = 'configAesKey';
const FIELD_IDENTIFIER = 'configIdentifier';
const FIELD_SALT = 'configSalt';
const FIELD_TIMESTAMP = 'configTimestamp';
const FIELD_EXPIRY = 'configExpiryTimestamp';
const FIELD_LOCK_MODES = 'lockModes';
const FIELD_LOCK_MODES_HASH = 'lockModesHash';
const FIELD_HWID = 'configHwid';
const FIELD_OPERATOR = 'configLockMobileOperatorId';
const FIELD_DATA = 'configData';
const FIELD_MESSAGE = 'configMessage';
const EMBEDDED_JSON_FIELDS = ['v2rRawJson', 'overwriteServerData'];

export class EhiError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EhiError';
  }
}

export function parseContainer(data: Buffer): Buffer {
  let pos = 0;
  const take = (n: number): Buffer => {
    if (pos + n > data.length) {
      throw new EhiError('ملف .ehi مقصوص أو تالف');
    }
    const chunk = data.subarray(pos, pos + n);
    pos += n;
    return chunk;
  };

  const len1 = take(2).readUInt16BE(0);
  take(len1);
  take(8);
  const len2 = take(2).readUInt16BE(0);
  take(len2);
  const payloadLen = take(4).readUInt32BE(0);
  take(8);
  const payload = take(payloadLen);
  if (!payload.length) {
    throw new EhiError('لا توجد بيانات مشفّرة داخل الملف');
  }
  return payload;
}

function collectPayloadCandidates(data: Buffer): Buffer[] {
  const candidates: Buffer[] = [];
  const seen = new Set<string>();
  const add = (buf: Buffer | null) => {
    if (!buf || buf.length < 16 || buf.length % 16 !== 0) return;
    const key = `${buf.byteOffset}:${buf.length}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push(buf);
  };

  try {
    add(parseContainer(data));
  } catch {
    // try alternate layouts below
  }

  // Try classic header layout with tolerant payloadLen / minor skip shifts
  try {
    if (data.length > 24) {
      const len1 = data.readUInt16BE(0);
      const after1 = 2 + len1 + 8;
      if (len1 < 8192 && after1 + 2 <= data.length) {
        const len2 = data.readUInt16BE(after1);
        const after2 = after1 + 2 + len2;
        if (len2 < 8192 && after2 + 4 <= data.length) {
          const baseStart = after2 + 4 + 8;
          for (const shift of [0, -8, -4, 4, 8, -12, 12]) {
            const start = baseStart + shift;
            if (start < 0 || start >= data.length) continue;
            const avail = data.length - start;
            const aligned = Math.floor(avail / 16) * 16;
            if (aligned >= 16) add(data.subarray(start, start + aligned));
          }
        }
      }
    }
  } catch {
    // ignore
  }

  // Fallback: raw payload (no container header)
  if (data.length >= 32 && data.length % 16 === 0) {
    add(data);
  }
  return candidates;
}

function unpadLenient(data: Buffer): Buffer {
  if (data.length < 16) return data;
  const tail = data.subarray(data.length - 16);
  const pad = tail[15];
  if (pad >= 1 && pad <= 16) {
    for (let i = 1; i <= pad; i++) {
      if (tail[16 - i] !== pad) return data;
    }
    return data.subarray(0, data.length - pad);
  }
  return data;
}

function splitOuter(text: string): Array<[string, string]> {
  const parts = text.split(':');
  const pairs: Array<[string, string]> = [];
  if (parts.length >= 3) pairs.push([parts[0], parts[2]]);
  if (parts.length >= 2) pairs.push([parts[0], parts[1]]);
  return pairs;
}

function tryParseJsonSlice(buf: Buffer): Record<string, any> | null {
  const start = buf.indexOf(0x7b); // '{'
  if (start < 0) return null;
  const end = buf.lastIndexOf(0x7d); // '}'
  const slices = [buf.subarray(start)];
  if (end > start && end + 1 < buf.length) {
    slices.push(buf.subarray(start, end + 1));
  }
  for (const slice of slices) {
    try {
      const obj = JSON.parse(slice.toString('utf8'));
      if (obj && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).length > 0) {
        return obj;
      }
    } catch {
      continue;
    }
  }
  return null;
}

function tryCandidate(payload: Buffer, ivHex: string): Record<string, any> | null {
  const iv = Buffer.from(ivHex, 'hex');
  let text1: string;
  try {
    const layer1 = unpadLenient(aesCbcDecryptRaw(payload, L1_KEY, iv));
    try {
      text1 = toUtf8Strict(layer1);
    } catch {
      const rawUtf8 = layer1.toString('utf8');
      if (!rawUtf8.includes(':')) return null;
      text1 = rawUtf8;
    }
  } catch {
    return null;
  }

  for (const [ivB64, ctB64] of splitOuter(text1)) {
    let rawLayer3: Buffer;
    try {
      const innerIv = b64decodeAny(ivB64);
      const innerCt = b64decodeAny(ctB64.replace(/[\0\s]+$/, ''));
      if (innerIv.length !== 16 || !innerCt.length || innerCt.length % 16 !== 0) {
        continue;
      }
      const layer2 = unpadLenient(aesCbcDecryptRaw(innerCt, L2_KEY, innerIv));
      rawLayer3 = xxteaDecrypt(layer2, XXTEA_KEY);
    } catch {
      continue;
    }
    if (!rawLayer3.length) continue;

    const layer3Candidates: Buffer[] = [];
    if (rawLayer3.length >= 4) {
      const declared = rawLayer3.readUInt32LE(rawLayer3.length - 4);
      if (declared >= 1 && declared <= rawLayer3.length) {
        layer3Candidates.push(rawLayer3.subarray(0, declared));
      } else {
        let end = rawLayer3.length;
        while (end > 0 && rawLayer3[end - 1] === 0) end--;
        layer3Candidates.push(rawLayer3.subarray(0, end));
      }
    }
    layer3Candidates.push(rawLayer3);

    for (const candidate of layer3Candidates) {
      const obj = tryParseJsonSlice(candidate);
      if (obj) return obj;
    }
  }
  return null;
}

function xorLayer(encoded: string, key: string): string | null {
  if (encoded === null || encoded === undefined) return null;
  if (!encoded.trim()) return '';
  if (!key) return null;

  const reversed = [...encoded].reverse().join('');
  const clean = reversed.replace(/[\?\s]+/g, '');
  let decoded: Buffer;
  try {
    decoded = b64decodeWithAlphabet(clean, EHI_ALPHABET);
  } catch {
    return null;
  }

  let hexText: string;
  try {
    hexText = toUtf8Strict(decoded);
  } catch {
    return null;
  }
  if (hexText.length % 2 !== 0) hexText = '0' + hexText;
  if (!isValidHex(hexText)) return null;

  const ciphertext = Buffer.from(hexText, 'hex');
  const kb = Buffer.from(key, 'utf8');
  const bytes: number[] = [];
  for (let i = 0; i < ciphertext.length; i++) {
    const b = ciphertext[i] ^ kb[i % kb.length];
    if (b !== 0) bytes.push(b);
  }
  try {
    return toUtf8Strict(Buffer.from(bytes));
  } catch {
    return null;
  }
}

function decodeMessage(encoded: string): string {
  let text: string;
  try {
    text = b64decodeAny(encoded).toString('utf8');
  } catch {
    return encoded;
  }
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out += String.fromCharCode((code ^ MSG_XOR_KEY[i % MSG_XOR_KEY.length]) & 0xffff);
  }
  return out;
}

function extractEmbeddedJson(raw: string): any {
  const start = raw.indexOf('{');
  const end = raw.lastIndexOf('}');
  if (start < 0 || end <= start) return null;
  try {
    return JSON.parse(raw.slice(start, end + 1));
  } catch {
    return null;
  }
}

function cleanFields(config: Record<string, any>, salt: string): Record<string, any> {
  const out: Record<string, any> = {};
  for (const [field, value] of Object.entries(config)) {
    if (typeof value === 'string' && value.trim()) {
      if (field === FIELD_MESSAGE) {
        out[field] = decodeMessage(value);
        continue;
      }
      const decoded = xorLayer(value, salt);
      out[field] = decoded !== null ? decoded : value;
    } else {
      out[field] = value;
    }
  }
  for (const field of EMBEDDED_JSON_FIELDS) {
    const val = out[field];
    if (typeof val === 'string') {
      const parsed = extractEmbeddedJson(val);
      if (parsed !== null) {
        out[field] = parsed;
      }
    }
  }
  return out;
}

function pythonRepr(value: any): string {
  if (value === null || value === undefined) return 'None';
  if (value === true) return 'True';
  if (value === false) return 'False';
  if (typeof value === 'number') return String(value);
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    return `[${value.map((v) => (typeof v === 'string' ? `'${v}'` : pythonRepr(v))).join(', ')}]`;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).map(
      ([k, v]) => `'${k}': ${typeof v === 'string' ? `'${v}'` : pythonRepr(v)}`
    );
    return `{${entries.join(', ')}}`;
  }
  return JSON.stringify(value);
}

function masterKey(config: Record<string, any>, usePythonRepr = false): Buffer {
  const material = (value: any): string => {
    if (usePythonRepr) return pythonRepr(value);
    if (value === null || value === undefined) return 'None';
    if (value === true) return 'True';
    if (value === false) return 'False';
    if (typeof value === 'number') return String(value);
    if (typeof value === 'string') return value;
    return JSON.stringify(value);
  };

  const hasContent = (value: any): boolean => {
    if (value === null || value === undefined || value === false) return false;
    if (value === true) return true;
    if (typeof value === 'number') return value !== 0;
    if (typeof value === 'string') return value !== '';
    if (Array.isArray(value)) return value.length > 0;
    if (typeof value === 'object') return Object.keys(value).length > 0;
    return true;
  };

  const buf: string[] = [];
  for (const field of [FIELD_AES_KEY, FIELD_IDENTIFIER, FIELD_SALT]) {
    if (field in config && hasContent(config[field])) {
      buf.push(material(config[field]));
    }
  }
  for (const field of [FIELD_TIMESTAMP, FIELD_EXPIRY]) {
    const value = material(field in config ? config[field] : '0');
    if (value) buf.push(value);
  }
  for (const field of [FIELD_LOCK_MODES, FIELD_LOCK_MODES_HASH, FIELD_HWID, FIELD_OPERATOR]) {
    if (field in config && hasContent(config[field])) {
      buf.push(material(config[field]));
    }
  }
  return sha256(buf.join(''));
}

function decryptLocked(config: Record<string, any>): Record<string, any> {
  const salt = typeof config[FIELD_SALT] === 'string' && config[FIELD_SALT]
    ? config[FIELD_SALT]
    : DEFAULT_SALT;
  const encoded = config[FIELD_DATA];
  if (typeof encoded !== 'string' || !encoded) {
    throw new EhiError('قسم القفل لا يحتوي بيانات (configData)');
  }
  const xorData = xorLayer(encoded, salt);
  if (xorData === null) {
    throw new EhiError('تعذّر فك طبقة XOR الأولى في القفل');
  }
  const raw = b64decodeAny(xorData);
  if (raw.length < 0x32 + 16) {
    throw new EhiError('بيانات القفل غير صالحة');
  }

  const timeCost = raw.readUInt32LE(1);
  const memoryCost = raw.readUInt32LE(5);
  const parallelism = raw[9];
  const argonSalt = raw.subarray(0x0a, 0x1a);
  const nonce = raw.subarray(0x1a, 0x32);
  const aad = raw.subarray(0, 0x1a);
  const ciphertext = raw.subarray(0x32);

  if (
    timeCost < 1 ||
    timeCost > 8 ||
    memoryCost < 1 ||
    memoryCost > 131072 ||
    parallelism < 1 ||
    parallelism > 8
  ) {
    throw new EhiError('معطيات Argon2 غير منطقية — الملف تالف');
  }

  let plain: Buffer | null = null;
  let lastErr: any = null;
  for (const usePy of [false, true]) {
    const master = masterKey(config, usePy);
    const derived = argon2id(new Uint8Array(master), new Uint8Array(argonSalt), {
      t: timeCost,
      m: memoryCost,
      p: parallelism,
      dkLen: 32,
    });
    try {
      plain = xchacha20poly1305Decrypt(ciphertext, Buffer.from(derived), nonce, aad);
      break;
    } catch (err) {
      lastErr = err;
    }
  }
  if (!plain) {
    throw new EhiError(`فشل فك القفل المتقدم (Argon2id/XChaCha20): ${lastErr?.message || 'authentication failed'}`);
  }
  const obj = tryParseJsonSlice(plain);
  if (!obj) {
    throw new EhiError('محتوى القفل ليس JSON');
  }
  return obj;
}

export function decrypt(data: Buffer): Record<string, any> {
  const payloads = collectPayloadCandidates(data);
  if (!payloads.length) {
    throw new EhiError('ملف .ehi مقصوص أو تالف — لم يتم العثور على حاوية مشفّرة');
  }
  let config: Record<string, any> | null = null;
  let mode: string | null = null;

  for (const payload of payloads) {
    for (const [name, iv] of OUTER_IVS) {
      const got = tryCandidate(payload, iv);
      if (got !== null) {
        config = got;
        mode = name;
        break;
      }
    }
    if (config !== null) break;
  }
  if (config === null) {
    throw new EhiError('تعذّر فك الحاوية — الملف ليس .ehi صالحًا أو نسخة غير مدعومة');
  }

  let salt: any = config[FIELD_SALT] || DEFAULT_SALT;
  if (mode === 'locked') {
    config = decryptLocked(config);
    salt = config[FIELD_SALT] || salt;
  }

  const cleaned = cleanFields(config, typeof salt === 'string' ? salt : DEFAULT_SALT);
  return { format: 'ehi', protection: mode, config: cleaned };
}

/**
 * Decrypt a standalone HTTP Injector lock payload (the JSON object that holds
 * configData / configSalt / lockModes, as stored inside .ehil files).
 */
export function decryptLockedFile(input: Record<string, any>): Record<string, any> {
  if (!input || typeof input !== 'object') {
    throw new EhiError('محتوى القفل ليس كائن JSON صالح');
  }
  const saltBefore = input[FIELD_SALT] || DEFAULT_SALT;
  const unlocked = decryptLocked(input);
  const saltAfter = unlocked[FIELD_SALT] || saltBefore;
  return cleanFields(unlocked, typeof saltAfter === 'string' ? saltAfter : DEFAULT_SALT);
}
