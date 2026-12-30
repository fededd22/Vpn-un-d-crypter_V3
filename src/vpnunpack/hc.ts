import { b64decodeAny, chacha20LegacyXor, isValidHex, toUtf8Strict } from './cryptoUtils.js';

export const OUTER_XOR_KEY = Buffer.from('e382e4b8adc386f09f9293', 'hex');
export const STATIC_NONCE = Buffer.alloc(8, 0xdb);
export const AUTH_TAG_BYTES = 16;

export const CHACHA_KEYS = [
  Buffer.from('2be4342943c6f91ff58987f41a1aafd179eeb4e053f5cea55b11d6a7db58bd7d', 'hex'),
  Buffer.from('3380aa278b744ba5b529a7f32fa803e48749280dae378345d9b526cf1dbce372', 'hex'),
  Buffer.from('cea9305c95168b162a335b137c61983b8df54e6375da01136547890f14c5fac3', 'hex'),
  Buffer.from('4beeace0e42bae8f29470cf40cf2dfacd5f4e1f751912bf52e803c8c85792193', 'hex'),
  Buffer.from('f8e5f6ebea90558eb32229da24fd0fb7d813091dafe89bb2954fda33b4c60f63', 'hex'),
  Buffer.from('81342f558a6273bac4548d473f54c4ffc7c41747dee81369acab9c787d41ab9c', 'hex'),
  Buffer.from('45635e6fc70486e2fd10d3c2b4780f02d0b4c5f4aa929fc54f86bb8fa4417944', 'hex'),
  Buffer.from('3d632a251c9820f2baf83e15498d27548fc67921cb437f8ce48505989378adea', 'hex'),
];

export const KEY_FILE = CHACHA_KEYS[5];
export const KEY_SLOTS = CHACHA_KEYS[1];
export const KEY_FIELDS = CHACHA_KEYS[7];

export const SLOT_COUNT = 32;
export const TOKEN_NAMES = [
  'payload', 'proxy', 'lockAllConfig', 'blockedByRoot', 'expiryTime',
  'noteEnabled', 'notes', 'sshField', 'mobileDataAndLockProvider',
  'unlockUserAndPass', 'ovpnConfig', 'ovpnUserAndPass', 'sni',
  'unlockUserAndPass2', 'unknown14', 'blockedByHwid', 'cloudconfig',
  'psiphon', 'name', 'blockArea', 'connectionMode', 'blockedByPassword',
  'unknown22', 'extraSniffer', 'unknown24', 'v2rayEnabled', 'v2rayConfig',
  'version', 'slowdnsEnabled', 'slowdnsServer', 'slowdnsPublickey',
  'dnsResolver',
];

const JKL_KEY_OLD = Buffer.from([
  0xd5, 0xd4, 0xd3, 0xd2, 0xd1, 0xd0, 0xcf, 0xce, 0xcd, 0xcc, 0xbd, 0xbc,
  0xbb, 0xba, 0xb9, 0xb8, 0xb7, 0xb6, 0xb5, 0xb4,
]);

const BRAILLE_ALPHABET = Array.from(
  '⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚'
);

const NUMERIC_PAIRS = /(-?[0-9]+)\.(-?[0-9]+)/g;
const SSH_CREDENTIALS = /^([A-Za-z0-9_.-]+):([0-9-]+)@(.+):(.+)$/;
const CREDENTIALS = /^([^:]+):(.+)$/;
const HOSTLIKE_VALUE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,})$/;

export class HcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HcError';
  }
}

export class HcModernNotSupported extends HcError {
  constructor(message: string) {
    super(message);
    this.name = 'HcModernNotSupported';
  }
}

function streamDecrypt(hexText: string, key: Buffer, nonce: Buffer): string | null {
  const clean = hexText.replace(/\s+/g, '');
  if (!isValidHex(clean)) return null;
  const ciphertext = Buffer.from(clean, 'hex');
  if (ciphertext.length < AUTH_TAG_BYTES) return null;
  const body = ciphertext.subarray(0, ciphertext.length - AUTH_TAG_BYTES);
  const plain = chacha20LegacyXor(body, key, nonce, 1n);
  return plain.toString('utf8');
}

export function openOuter(data: Buffer): Record<string, any> {
  let text: string;
  try {
    text = toUtf8Strict(data);
  } catch {
    text = data.toString('latin1');
  }
  const xored = Buffer.allocUnsafe(text.length);
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 0xff) {
      throw new HcError('الملف يحتوي حروفًا غير متوقّعة — ليس .hc');
    }
    const b = code ^ OUTER_XOR_KEY[i % OUTER_XOR_KEY.length];
    xored[i] = b;
    const isHex =
      (b >= 0x30 && b <= 0x39) ||
      (b >= 0x41 && b <= 0x46) ||
      (b >= 0x61 && b <= 0x66);
    if (!isHex) {
      throw new HcError('طبقة XOR الأولى لم تُنتج hex — ملف .hc غير مدعوم');
    }
  }
  if (!xored.length) {
    throw new HcError('طبقة XOR الأولى لم تُنتج hex — ملف .hc غير مدعوم');
  }
  const plain = streamDecrypt(xored.toString('ascii'), KEY_FILE, STATIC_NONCE);
  if (plain === null) {
    throw new HcError('تعذّر فك الحاوية الخارجية');
  }
  let outer: any;
  try {
    outer = JSON.parse(plain);
  } catch {
    throw new HcError('الحاوية الخارجية ليست JSON');
  }
  if (!outer || typeof outer !== 'object' || Array.isArray(outer)) {
    throw new HcError('الحاوية الخارجية ليست كائن JSON');
  }
  return outer;
}

function decodeNestedBase64(value: string): string {
  if (!value) return value;
  let buf: Buffer;
  try {
    buf = Buffer.from(b64decodeAny(value));
  } catch {
    return value;
  }
  for (let i = 0; i < buf.length; i++) {
    buf[i] ^= JKL_KEY_OLD[i % JKL_KEY_OLD.length];
  }
  let text: string;
  try {
    text = toUtf8Strict(buf);
  } catch {
    return value;
  }
  try {
    return toUtf8Strict(b64decodeAny(text));
  } catch {
    return value;
  }
}

function decodeNumericPairs(value: string): string {
  const matches = [...value.matchAll(NUMERIC_PAIRS)];
  const iv = matches.length;
  const out: number[] = [];
  for (const m of matches) {
    try {
      if (m[1].length > 64 || m[2].length > 12) continue;
      const first = BigInt(m[1]);
      const second = BigInt(m[2]);
      const exponent = second - BigInt(iv);
      if (exponent < 0n || exponent > 127n) continue;
      const q = (first - BigInt(iv)) >> exponent;
      const byte = Number(q & 0xffn);
      out.push(byte & 0xff);
    } catch {
      continue;
    }
  }
  return Buffer.from(out).toString('utf8');
}

function decodeCredential(value: string): string {
  if (HOSTLIKE_VALUE.test(value.trim())) return value;
  const decoded = decodeNumericPairs(value);
  return decoded || value;
}

function decodeBraille(value: string): string {
  const chars = Array.from(value);
  const out: number[] = [];
  for (let i = 0; i < chars.length - 1; i += 2) {
    const first = BRAILLE_ALPHABET.indexOf(chars[i]);
    const second = BRAILLE_ALPHABET.indexOf(chars[i + 1]);
    if (first < 0 || second < 0) return value;
    out.push((first * 16 + second) & 0xff);
  }
  try {
    return toUtf8Strict(Buffer.from(out));
  } catch {
    return value;
  }
}

function processCredentials(raw: string, isSsh: boolean): string {
  if (!raw) return raw;
  let value = raw;
  if (isSsh && BRAILLE_ALPHABET.includes(Array.from(raw)[0])) {
    value = decodeBraille(raw);
  }
  if (isSsh) {
    const m = SSH_CREDENTIALS.exec(value);
    if (!m) return value;
    return `${m[1]}:${m[2]}@${decodeCredential(m[3])}:${decodeCredential(m[4])}`;
  }
  const m = CREDENTIALS.exec(value);
  if (!m) return value;
  return `${decodeCredential(m[1])}:${decodeCredential(m[2])}`;
}

function isHexToken(value: string): boolean {
  return value.length >= 16 && /^[0-9a-fA-F]+$/.test(value);
}

function decodeSlot(raw: string, index: number, nonce: Buffer): any {
  let value = raw;
  if (isHexToken(raw)) {
    const decoded = streamDecrypt(raw, KEY_FIELDS, nonce);
    if (decoded !== null) value = decoded;
  }
  value = decodeNestedBase64(value);
  if (index === 7) value = processCredentials(value, true);
  else if (index === 11) value = processCredentials(value, false);

  if (value.startsWith('{') || value.startsWith('[')) {
    try {
      return JSON.parse(value);
    } catch {
      // leave as string
    }
  }
  return value;
}

function dynamicNonce(
  password: string | null,
  hwid: string | null,
  provider: string | null,
  area: string | null
): Buffer {
  const materialStr =
    hwid && !password && !provider && !area
      ? hwid + hwid
      : [password, hwid, provider, area].filter(Boolean).join('');
  const material = Buffer.from(materialStr, 'utf8');
  const nonce = Buffer.from(STATIC_NONCE);
  for (let i = 0; i < Math.min(material.length, nonce.length); i++) {
    nonce[i] = material[i];
  }
  return nonce;
}

function meta(obj: Record<string, any>, key: string): string | null {
  const raw = obj[key];
  if (typeof raw !== 'string' || !raw) return null;
  const decoded = streamDecrypt(raw, KEY_FIELDS, STATIC_NONCE);
  return decoded || null;
}

export function decrypt(data: Buffer): Record<string, any> {
  const outer = openOuter(data);
  if (outer.a === 'HCCFG') {
    throw new HcModernNotSupported(
      'نسخة HTTP Custom الحديثة (v4/v5/n19) مشفّرة بمفاتيح أصليّة داخل المكتبة — هحاول أستخرج اللي فيها بالطرق العامة'
    );
  }

  const container = outer.a;
  if (!container || typeof container !== 'object' || Array.isArray(container)) {
    throw new HcError('بنية الملف غير متوقّعة (لا يوجد حقل السلات)');
  }
  const ciphertext = container.xy;
  const delimiter = container.uv;
  if (typeof ciphertext !== 'string' || typeof delimiter !== 'string' || !delimiter) {
    throw new HcError('بنية الملف غير متوقّعة (xy/uv)');
  }

  const password = meta(outer, 'e');
  const hwid = meta(container, 'bb');
  const provider = meta(container, 'ed');
  const area = meta(container, 'fe');
  const nonce = dynamicNonce(password, hwid, provider, area);

  const stream = streamDecrypt(ciphertext, KEY_SLOTS, STATIC_NONCE);
  if (stream === null) {
    throw new HcError('تعذّر فك خانة الإعدادات');
  }
  const slots = stream.split(delimiter);
  if (slots.length !== SLOT_COUNT) {
    throw new HcError(`عدد الخانات ${slots.length} بدل ${SLOT_COUNT} — نسخة غير مدعومة`);
  }

  const config: Record<string, any> = {};
  for (let index = 0; index < slots.length; index++) {
    if (index === 22 || index === 24) continue;
    config[TOKEN_NAMES[index]] = decodeSlot(slots[index], index, nonce);
  }

  const protections: Record<string, string> = {};
  if (password) protections.password = password;
  if (hwid) protections.hwid = hwid;
  if (provider) protections.provider = provider;
  if (area) protections.area = area;
  if (config.lockAllConfig === 'true') protections.lockAllConfig = 'true';
  if (config.blockedByRoot === 'true') protections.blockedByRoot = 'true';
  if (config.blockedByHwid === 'true') protections.blockedByHwid = 'true';
  if (config.blockedByPassword === 'true') protections.blockedByPassword = 'true';
  if (config.blockArea === 'true') protections.blockArea = 'true';
  if (config.mobileDataAndLockProvider === 'true') {
    protections.mobileDataAndLockProvider = 'true';
  }
  if (config.extraSniffer === 'true') protections.extraSniffer = 'true';
  if (config.expiryTime) protections.expiryTime = String(config.expiryTime);
  if (config.version) protections.version = String(config.version);

  const rawSlotsSize = slots.reduce((sum, slot) => sum + slot.length, 0);
  const out: Record<string, any> = {
    format: 'hc',
    protection: 'legacy-810',
    protections,
    dynamic_nonce: nonce.toString('hex'),
    config,
  };
  if (rawSlotsSize <= 512 * 1024) {
    out.raw_slots = slots;
  }
  return out;
}
