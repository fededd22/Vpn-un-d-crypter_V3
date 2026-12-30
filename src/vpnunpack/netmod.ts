import { aesEcbDecryptRaw, b64decodeAny, pkcs7UnpadStrict, toUtf8Strict } from './cryptoUtils.js';

export const KEYS = [
  Buffer.from('<n3t5yn4^n3tm0d>', 'ascii'),
  Buffer.from('_netsyna_netmod_', 'ascii'),
  Buffer.from('nicetrybuddygoon', 'ascii'),
];

export class NetmodError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NetmodError';
  }
}

export function cleanPayload(text: string): [string, string] {
  let clean = text.replace(/\s+/g, '');
  let scheme = '';
  const idx = clean.indexOf('://');
  if (idx >= 0) {
    scheme = clean.slice(0, idx);
    clean = clean.slice(idx + 3);
  }
  const rem = clean.length % 4;
  if (rem) clean += '='.repeat(4 - rem);
  return [scheme, clean];
}

function tryParseJsonObject(raw: string): Record<string, any> | null {
  const clean = raw.replace(/^\uFEFF/, '').replace(/\0+$/, '').trim();
  if (!clean.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(clean);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  } catch {
    return null;
  }
  return null;
}

function parseNetmodOpts(obj: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = { ...obj };
  for (const key of ['Common', 'Profiles', 'SSH']) {
    if (!Array.isArray(out[key])) continue;
    out[key] = out[key].map((item: any) => {
      if (!item || typeof item !== 'object') return item;
      const copy = { ...item };
      if (typeof copy.Opts === 'string') {
        const parsedOpts = tryParseJsonObject(copy.Opts);
        if (parsedOpts) copy.Opts = parsedOpts;
      }
      return copy;
    });
  }
  return out;
}

function isNetmodContainer(obj: Record<string, any>): boolean {
  return (
    Array.isArray(obj.Common) ||
    Array.isArray(obj.Profiles) ||
    Array.isArray(obj.SSH) ||
    'Version Android' in obj ||
    'Prevent Root' in obj
  );
}

export function decryptText(text: string): { scheme: string; decoded: string; raw: string } {
  const [rawScheme, payload] = cleanPayload(text);
  let ciphertext: Buffer;
  try {
    ciphertext = b64decodeAny(payload);
  } catch {
    throw new NetmodError('الجزء المشفّر ليس base64 صالحًا');
  }
  if (!ciphertext.length || ciphertext.length % 16 !== 0) {
    throw new NetmodError('طول البيانات غير صحيح — انسخ الرابط كاملًا');
  }

  for (const key of KEYS) {
    try {
      const plain = pkcs7UnpadStrict(aesEcbDecryptRaw(ciphertext, key), 16);
      const decoded = toUtf8Strict(plain);
      const scheme = rawScheme.toLowerCase().startsWith('nm-') ? rawScheme.slice(3) : rawScheme;
      return { scheme, decoded, raw: scheme ? `${scheme}://${decoded}` : decoded };
    } catch {
      continue;
    }
  }
  throw new NetmodError('مفيش مفتاح معروف يفك الملف ده');
}

export function decrypt(data: Buffer): Record<string, any> {
  let text: string;
  try {
    text = toUtf8Strict(data).trim();
  } catch {
    throw new NetmodError('الملف ليس نصًا (.nm)');
  }
  if (!text) throw new NetmodError('ملف فارغ');
  const { scheme, decoded, raw } = decryptText(text);
  const parsed = tryParseJsonObject(decoded);
  if (parsed && (!scheme || isNetmodContainer(parsed))) {
    return { format: 'netmod', protection: 'aes-ecb', config: parseNetmodOpts(parsed) };
  }
  return { format: 'netmod', protection: 'aes-ecb', config: { decrypted: raw } };
}
