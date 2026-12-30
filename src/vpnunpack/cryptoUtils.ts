import crypto from 'node:crypto';

// ----------------------------------------------------------------------------
// AES
// ----------------------------------------------------------------------------

function aesAlgo(mode: 'cbc' | 'ecb' | 'cfb', key: Buffer): string {
  const bits = key.length * 8;
  if (bits !== 128 && bits !== 192 && bits !== 256) {
    throw new Error(`aes: unsupported key length ${key.length}`);
  }
  return `aes-${bits}-${mode}`;
}

export function aesCbcDecryptRaw(data: Buffer, key: Buffer, iv: Buffer): Buffer {
  if (!data.length || data.length % 16 !== 0) {
    throw new Error('cbc: bad length');
  }
  const decipher = crypto.createDecipheriv(aesAlgo('cbc', key), key, iv);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function aesCbcEncrypt(data: Buffer, key: Buffer, iv: Buffer): Buffer {
  const pad = 16 - (data.length % 16);
  const padded = Buffer.concat([data, Buffer.alloc(pad, pad)]);
  const cipher = crypto.createCipheriv(aesAlgo('cbc', key), key, iv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(padded), cipher.final()]);
}

export function aesEcbDecryptRaw(data: Buffer, key: Buffer): Buffer {
  if (!data.length || data.length % 16 !== 0) {
    throw new Error('ecb: bad length');
  }
  const decipher = crypto.createDecipheriv(aesAlgo('ecb', key), key, null);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function aesEcbEncrypt(data: Buffer, key: Buffer): Buffer {
  const pad = 16 - (data.length % 16);
  const padded = Buffer.concat([data, Buffer.alloc(pad, pad)]);
  const cipher = crypto.createCipheriv(aesAlgo('ecb', key), key, null);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(padded), cipher.final()]);
}

export function aesCfbDecryptRaw(data: Buffer, key: Buffer, iv: Buffer): Buffer {
  const decipher = crypto.createDecipheriv(aesAlgo('cfb', key), key, iv);
  decipher.setAutoPadding(false);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function aesCfbEncrypt(data: Buffer, key: Buffer, iv: Buffer): Buffer {
  const cipher = crypto.createCipheriv(aesAlgo('cfb', key), key, iv);
  cipher.setAutoPadding(false);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

export function pkcs7Unpad(data: Buffer, block = 16): Buffer {
  if (!data.length || data.length < block) return data;
  const pad = data[data.length - 1];
  if (pad >= 1 && pad <= block) {
    for (let i = 1; i <= pad; i++) {
      if (data[data.length - i] !== pad) return data;
    }
    return data.subarray(0, data.length - pad);
  }
  return data;
}

export function pkcs7UnpadStrict(data: Buffer, block = 16): Buffer {
  if (!data.length || data.length % block !== 0) {
    throw new Error('pkcs7: bad length');
  }
  const pad = data[data.length - 1];
  if (pad < 1 || pad > block) {
    throw new Error('pkcs7: bad padding');
  }
  for (let i = 1; i <= pad; i++) {
    if (data[data.length - i] !== pad) {
      throw new Error('pkcs7: bad padding');
    }
  }
  return data.subarray(0, data.length - pad);
}

// ----------------------------------------------------------------------------
// Pure JS ChaCha20 (supports legacy 8-byte nonce + 64-bit LE counter)
// Matches Python cryptography.hazmat.primitives.ciphers.algorithms.ChaCha20
// ----------------------------------------------------------------------------

function rotl32(v: number, c: number): number {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarter(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 7);
}

function chachaBlock(state: Uint32Array, out: Buffer): void {
  const x = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    quarter(x, 0, 4, 8, 12);
    quarter(x, 1, 5, 9, 13);
    quarter(x, 2, 6, 10, 14);
    quarter(x, 3, 7, 11, 15);
    quarter(x, 0, 5, 10, 15);
    quarter(x, 1, 6, 11, 12);
    quarter(x, 2, 7, 8, 13);
    quarter(x, 3, 4, 9, 14);
  }
  for (let i = 0; i < 16; i++) {
    out.writeUInt32LE((x[i] + state[i]) >>> 0, i * 4);
  }
}

export function chacha20LegacyXor(
  data: Buffer,
  key: Buffer,
  nonce8: Buffer,
  counter: bigint | number = 0n
): Buffer {
  if (key.length !== 32) throw new Error('chacha20: key must be 32 bytes');
  if (nonce8.length !== 8) throw new Error('nonce must be 8 bytes');
  const out = Buffer.allocUnsafe(data.length);
  if (data.length === 0) return out;

  const state = new Uint32Array(16);
  // "expand 32-byte k"
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) {
    state[4 + i] = key.readUInt32LE(i * 4);
  }
  let ctr = BigInt(counter);
  state[12] = Number(ctr & 0xffffffffn) >>> 0;
  state[13] = Number((ctr >> 32n) & 0xffffffffn) >>> 0;
  state[14] = nonce8.readUInt32LE(0);
  state[15] = nonce8.readUInt32LE(4);

  const block = Buffer.allocUnsafe(64);
  for (let offset = 0; offset < data.length; offset += 64) {
    state[12] = Number(ctr & 0xffffffffn) >>> 0;
    state[13] = Number((ctr >> 32n) & 0xffffffffn) >>> 0;
    chachaBlock(state, block);
    const limit = Math.min(64, data.length - offset);
    for (let i = 0; i < limit; i++) {
      out[offset + i] = data[offset + i] ^ block[i];
    }
    ctr += 1n;
  }
  return out;
}

export function hchacha20(key: Buffer, nonce16: Buffer): Buffer {
  const st = new Uint32Array(16);
  st[0] = 0x61707865;
  st[1] = 0x3320646e;
  st[2] = 0x79622d32;
  st[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) st[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) st[12 + i] = nonce16.readUInt32LE(i * 4);

  for (let i = 0; i < 10; i++) {
    quarter(st, 0, 4, 8, 12);
    quarter(st, 1, 5, 9, 13);
    quarter(st, 2, 6, 10, 14);
    quarter(st, 3, 7, 11, 15);
    quarter(st, 0, 5, 10, 15);
    quarter(st, 1, 6, 11, 12);
    quarter(st, 2, 7, 8, 13);
    quarter(st, 3, 4, 9, 14);
  }
  const out = Buffer.allocUnsafe(32);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(st[i], i * 4);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(st[12 + i], (4 + i) * 4);
  return out;
}

function bufToBigIntLE(buf: Buffer): bigint {
  let result = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(buf[i]);
  }
  return result;
}

function bigIntToBufLE(val: bigint, len: number): Buffer {
  const out = Buffer.alloc(len);
  let v = val;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const POLY1305_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const POLY1305_P = (1n << 130n) - 5n;
const MASK_128 = (1n << 128n) - 1n;

export function poly1305Mac(key: Buffer, msg: Buffer): Buffer {
  const r = bufToBigIntLE(key.subarray(0, 16)) & POLY1305_CLAMP;
  const s = bufToBigIntLE(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
    const padded = Buffer.concat([chunk, Buffer.from([1])]);
    acc = ((acc + bufToBigIntLE(padded)) * r) % POLY1305_P;
  }
  acc = (acc + s) & MASK_128;
  return bigIntToBufLE(acc, 16);
}

export function xchacha20poly1305Decrypt(
  blob: Buffer,
  key: Buffer,
  nonce24: Buffer,
  aad: Buffer
): Buffer {
  if (nonce24.length !== 24) throw new Error('xchacha: nonce must be 24 bytes');
  if (blob.length < 16) throw new Error('xchacha: short payload');
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const nonce8 = nonce24.subarray(16, 24);
  const ct = blob.subarray(0, blob.length - 16);
  const tag = blob.subarray(blob.length - 16);

  const otk = chacha20LegacyXor(Buffer.alloc(32), subkey, nonce8, 0n);
  const aadPadLen = (16 - (aad.length % 16)) % 16;
  const ctPadLen = (16 - (ct.length % 16)) % 16;
  const lens = Buffer.alloc(16);
  lens.writeBigUInt64LE(BigInt(aad.length), 0);
  lens.writeBigUInt64LE(BigInt(ct.length), 8);
  const macInput = Buffer.concat([
    aad,
    Buffer.alloc(aadPadLen),
    ct,
    Buffer.alloc(ctPadLen),
    lens,
  ]);
  if (!poly1305Mac(otk, macInput).equals(tag)) {
    throw new Error('xchacha: authentication failed');
  }
  return chacha20LegacyXor(ct, subkey, nonce8, 1n);
}

// ----------------------------------------------------------------------------
// XXTEA
// ----------------------------------------------------------------------------

const DELTA = 0x9e3779b9;

function xxteaKeyWords(key: Buffer): Uint32Array {
  const raw = Buffer.alloc(16);
  key.copy(raw, 0, 0, Math.min(key.length, 16));
  const k = new Uint32Array(4);
  for (let i = 0; i < 4; i++) k[i] = raw.readUInt32LE(i * 4);
  return k;
}

export function xxteaDecrypt(data: Buffer, key: Buffer): Buffer {
  if (data.length < 8) return Buffer.alloc(0);
  const n = Math.floor(data.length / 4);
  const v = new Uint32Array(n);
  for (let i = 0; i < n; i++) v[i] = data.readUInt32LE(i * 4);
  const k = xxteaKeyWords(key);
  const rounds = 6 + Math.floor(52 / n);
  let total = Math.imul(rounds, DELTA) >>> 0;
  let y = v[0];
  while (total !== 0) {
    const e = (total >>> 2) & 3;
    for (let p = n - 1; p >= 0; p--) {
      const z = v[(p - 1 + n) % n];
      const mx =
        ((((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) >>> 0) ^
        (((total ^ y) + (k[(p & 3) ^ e] ^ z)) >>> 0);
      v[p] = (v[p] - mx) >>> 0;
      y = v[p];
    }
    total = (total - DELTA) >>> 0;
  }
  const out = Buffer.allocUnsafe(n * 4);
  for (let i = 0; i < n; i++) out.writeUInt32LE(v[i], i * 4);
  return out;
}

export function xxteaEncrypt(data: Buffer, key: Buffer): Buffer {
  let buf = data;
  if (buf.length < 8) {
    buf = Buffer.concat([buf, Buffer.alloc(8 - buf.length)]);
  }
  if (buf.length % 4 !== 0) {
    buf = Buffer.concat([buf, Buffer.alloc(4 - (buf.length % 4))]);
  }
  const n = buf.length / 4;
  const v = new Uint32Array(n);
  for (let i = 0; i < n; i++) v[i] = buf.readUInt32LE(i * 4);
  const k = xxteaKeyWords(key);
  const rounds = 6 + Math.floor(52 / n);
  let total = 0;
  let z = v[n - 1];
  for (let r = 0; r < rounds; r++) {
    total = (total + DELTA) >>> 0;
    const e = (total >>> 2) & 3;
    for (let p = 0; p < n; p++) {
      const y = v[(p + 1) % n];
      const mx =
        ((((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) >>> 0) ^
        (((total ^ y) + (k[(p & 3) ^ e] ^ z)) >>> 0);
      v[p] = (v[p] + mx) >>> 0;
      z = v[p];
    }
  }
  const out = Buffer.allocUnsafe(n * 4);
  for (let i = 0; i < n; i++) out.writeUInt32LE(v[i], i * 4);
  return out;
}

// ----------------------------------------------------------------------------
// Encoding helpers
// ----------------------------------------------------------------------------

export const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function b64decodeAny(text: string): Buffer {
  let clean = text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const rem = clean.length % 4;
  if (rem) clean += '='.repeat(4 - rem);
  return Buffer.from(clean, 'base64');
}

export function b64decodeStrict(text: string): Buffer | null {
  let clean = text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!clean) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null;
  const rem = clean.length % 4;
  if (rem === 1) return null;
  if (rem) clean += '='.repeat(4 - rem);
  return Buffer.from(clean, 'base64');
}

export function b64decodeWithAlphabet(text: string, alphabet: string): Buffer {
  const table = new Map<string, string>();
  for (let i = 0; i < Math.min(alphabet.length, B64_STD.length); i++) {
    table.set(alphabet[i], B64_STD[i]);
  }
  const compact = text.replace(/\s+/g, '');
  let mapped = '';
  for (const ch of compact) {
    mapped += table.get(ch) ?? ch;
  }
  const rem = mapped.length % 4;
  if (rem) mapped += '='.repeat(4 - rem);
  return Buffer.from(mapped, 'base64');
}

export function toUtf8Strict(buf: Buffer): string {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  return decoder.decode(buf);
}

export function isValidHex(text: string): boolean {
  return text.length > 0 && text.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(text);
}

export function concatUint8(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function sha256(data: string | Buffer): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function randomBytes(n: number): Buffer {
  return crypto.randomBytes(n);
}
