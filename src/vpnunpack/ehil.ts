import zlib from 'node:zlib';
import * as ehi from './ehi.js';
import { autoUnpack } from './auto.js';
import { b64decodeStrict, isValidHex } from './cryptoUtils.js';

export class EhilError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EhilError';
  }
}

function parseObject(text: string): Record<string, any> | null {
  const trimmed = text.replace(/\u0000+$/, '').trim();
  if (!trimmed.startsWith('{')) return null;
  try {
    const obj = JSON.parse(trimmed);
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
  } catch {
    return null;
  }
}

function lockCandidates(data: Buffer): Buffer[] {
  const out: Buffer[] = [data];
  const text = data.toString('utf8').trim();
  if (text.length) {
    const lines = text.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
    for (const line of lines.slice(0, 20)) {
      const compact = line.replace(/\s+/g, '');
      const b64 = b64decodeStrict(compact);
      if (b64 && b64.length >= 8) out.push(b64);
      if (isValidHex(compact) && compact.length >= 16) out.push(Buffer.from(compact, 'hex'));
    }
  }
  for (const fn of [zlib.inflateSync, zlib.gunzipSync, zlib.inflateRawSync]) {
    try {
      out.push(fn(data, { maxOutputLength: 4 * 1024 * 1024 }));
    } catch {
      // not this compression
    }
  }
  return out;
}

function lockedFromObject(obj: Record<string, any> | null): Record<string, any> | null {
  if (!obj) return null;
  if (typeof obj.configData === 'string' && obj.configData) {
    return ehi.decryptLockedFile(obj);
  }
  return null;
}

export function decrypt(data: Buffer): Record<string, any> {
  // 1) .ehil that still uses the classic EHI container (locked outer IV included)
  try {
    const res = ehi.decrypt(data);
    return { ...res, format: 'ehil' };
  } catch {
    // fall through to standalone lock file handling
  }

  // 2) Standalone lock JSON (raw / base64 / hex / compressed)
  for (const candidate of lockCandidates(data)) {
    const obj = parseObject(candidate.toString('utf8'));
    const unlocked = lockedFromObject(obj);
    if (unlocked) {
      return { format: 'ehil', protection: 'argon2id-xchacha20', config: unlocked };
    }
  }

  // 3) Auto-unwrapped JSON that contains the lock payload
  const hit = autoUnpack(data);
  if (hit && hit.parsed && typeof hit.parsed === 'object') {
    const unlocked = lockedFromObject(hit.parsed as Record<string, any>);
    if (unlocked) {
      return {
        format: 'ehil',
        protection: `argon2id-xchacha20 (${hit.chain.join(' > ') || 'raw'})`,
        config: unlocked,
      };
    }
  }

  throw new EhilError('تعذّر فك ملف .ehil — الملف تالف أو محمي بكلمة سر غير متاحة');
}
