import { chacha20LegacyXor, isValidHex, poly1305Mac, toUtf8Strict } from './cryptoUtils.js';

export const FIXED_NONCE = Buffer.from('74d0f3879f9d47f7', 'hex');
export const L1_KEY = Buffer.from(
  'c8a6a8ea102d5a0baf8fdb1b39cd615c0d07c1edcbde4e82cfdd309bc4587f6b',
  'hex'
);
export const L2_KEY = Buffer.from(
  '7f9db48ffde449ad19f9ed44b8b27eee334ab4a85b972dca8ff20e4e8ed44e4e',
  'hex'
);
export const L3_KEY = Buffer.from(
  'd39394517a48971f6e8555e994bee5bd835e5ab2f85fbd76bbd99800f32b967e',
  'hex'
);

const ENCRYPTED_FIELDS = ['g', 'l', 'h', 'i', 'o', 'p', 'v', 'w', 'x'];
const HOST_LIKE = new Set(['l', 'h', 'i', 'v', 'w', 'x']);
const HOST_RE = /([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/;

const KEY_MAP: Record<string, string> = {
  a: 'CONFIGS', b: 'NOTE', c: 'EXPIRY_DATE', e: 'CONFIG_NAME',
  f: 'PAYLOAD_ENABLED', g: 'PAYLOAD', h: 'PROXY', i: 'PROXY_PORT',
  j: 'TUNNEL_TYPE', k: 'PROXY_ENABLED', l: 'SNI_OR_HOST', m: 'PORT',
  n: 'IS_PREMIUM', o: 'USERNAME', p: 'PASSWORD', q: 'UDPGW_PORT',
  r: 'PROTOCOL', s: 'VERSION', t: 'ENCRYPTION', u: 'COMPRESSION',
  v: 'DNS', w: 'NS_SERVER', x: 'PUBKEY', y: 'IS_DEFAULT',
  z: 'SSH_PORT', ab: 'HWID_LOCK', ac: 'ROOT_LOCK', ad: 'PLAYSTORE_LOCK',
  ae: 'EXPIRY_LOCK', ag: 'PASSWORD_LOCK',
};

export class SscError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SscError';
  }
}

export function openAead(blob: Buffer, nonce: Buffer, key: Buffer): Buffer {
  if (blob.length < 16) throw new SscError('بيانات قصيرة جدًا');
  const ct = blob.subarray(0, blob.length - 16);
  const tag = blob.subarray(blob.length - 16);
  const polyKey = chacha20LegacyXor(Buffer.alloc(32), key, nonce, 0n);
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(ct.length), 0);
  const macInput = Buffer.concat([Buffer.alloc(8), ct, lenBuf]);
  if (!poly1305Mac(polyKey, macInput).equals(tag)) {
    throw new SscError('فشل التحقق من الوسم (كلمة سر/بصمة مختلفة؟)');
  }
  return chacha20LegacyXor(ct, key, nonce, 1n);
}

export function parseInput(data: Buffer): Buffer {
  let text: string;
  try {
    text = toUtf8Strict(data).trim();
  } catch {
    throw new SscError('الملف ليس نصًا صالحًا');
  }
  if (!text) throw new SscError('ملف فارغ');
  if (text.startsWith('ssc://')) {
    text = [...text.slice('ssc://'.length)].reverse().join('');
  }
  const compact = text.replace(/\s+/g, '');
  if (!isValidHex(compact)) {
    throw new SscError('الملف ليس hex — ليس .ssc');
  }
  return Buffer.from(compact, 'hex');
}

function deriveInnerNonce(userKey: string): Buffer | null {
  if (userKey.length !== 32) return null;
  const prefix = userKey.slice(0, 16);
  const suffix = userKey.slice(16, 32);
  const hex = [...suffix].reverse().join('') + '68' + prefix;
  if (!isValidHex(hex)) return null;
  const raw = Buffer.from(hex, 'hex');
  return raw.length >= 8 ? raw.subarray(0, 8) : null;
}

function cleanValue(value: string, field: string): string {
  const marker = '[crlf]';
  const idx = value.lastIndexOf(marker);
  if (idx >= 0) return value.slice(0, idx + marker.length);
  if (HOST_LIKE.has(field)) {
    const m = HOST_RE.exec(value);
    if (m) return m[1];
    return value.replace(/[^a-zA-Z0-9.\-_]/g, '');
  }
  return value;
}

function isReadablePlaintext(text: string): boolean {
  if (!text) return true;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0xfffd) return false;
    if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) return false;
  }
  return true;
}

function decryptField(raw: string, field: string, nonce: Buffer): string | null {
  if (raw.length < 32 || !isValidHex(raw)) return null;
  const ct = Buffer.from(raw, 'hex');
  // 1) Preferred: real SSH Custom ChaCha20-Poly1305 AEAD field (strips 16-byte tag)
  try {
    const plain = openAead(ct, nonce, L3_KEY);
    return plain.toString('utf8');
  } catch {
    // Not a valid Poly1305-tagged ciphertext; only allow legacy NUL-padded fallback
    // when it strictly yields valid readable UTF-8 and contains a NUL terminator.
    if (field === 'x') return null;
  }
  const plain = chacha20LegacyXor(ct, L3_KEY, nonce, 1n);
  const nulIdx = plain.indexOf(0);
  if (nulIdx < 0) return null;
  try {
    const text = toUtf8Strict(plain.subarray(0, nulIdx));
    if (!isReadablePlaintext(text)) return null;
    return cleanValue(text, field);
  } catch {
    return null;
  }
}

function decryptProfile(profile: Record<string, any>): void {
  const userKey = profile.b;
  if (typeof userKey !== 'string') return;
  const nonce = deriveInnerNonce(userKey);
  if (!nonce) return;
  for (const field of ENCRYPTED_FIELDS) {
    const value = profile[field];
    if (typeof value === 'string') {
      const decoded = decryptField(value, field, nonce);
      if (decoded !== null) profile[field] = decoded;
    }
  }
}

function remap(obj: any): any {
  if (Array.isArray(obj)) return obj.map(remap);
  if (obj && typeof obj === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(obj)) {
      out[KEY_MAP[k] ?? k] = remap(v);
    }
    return out;
  }
  return obj;
}

export function decrypt(data: Buffer): Record<string, any> {
  const ct = parseInput(data);
  const plain = openAead(ct, FIXED_NONCE, L1_KEY);
  const outer = JSON.parse(plain.toString('utf8'));
  if (!outer || typeof outer !== 'object' || Array.isArray(outer)) {
    throw new SscError('محتوى غير متوقّع');
  }

  let target = outer;
  const nonceText = outer.a;
  const nestedCt = outer.c;
  if (typeof nonceText === 'string' && nonceText.length >= 16 && typeof nestedCt === 'string') {
    try {
      const nested = JSON.parse(
        openAead(
          Buffer.from(nestedCt, 'hex'),
          Buffer.from(nonceText.slice(0, 16), 'hex'),
          L2_KEY
        ).toString('utf8')
      );
      if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
        target = nested;
      }
    } catch {
      target = outer;
    }
  }

  const configs = target.a;
  if (Array.isArray(configs)) {
    for (const profile of configs) {
      if (profile && typeof profile === 'object' && !Array.isArray(profile)) {
        decryptProfile(profile);
      }
    }
  }

  return { format: 'ssc', protection: 'aead-l1', config: remap(target) };
}
