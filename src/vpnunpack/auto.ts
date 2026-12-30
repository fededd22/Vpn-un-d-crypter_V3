import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  aesCbcDecryptRaw,
  aesEcbDecryptRaw,
  b64decodeStrict,
  isValidHex,
  pkcs7UnpadStrict,
  toUtf8Strict,
  xxteaDecrypt,
} from './cryptoUtils.js';

// ---------------------------------------------------------------------------
// Universal auto-detection / auto-decryption engine.
//
// Given ANY unknown file, it explores a bounded graph of reversible
// transforms (encoding layers, compression, archive entries, XOR/RC4/AES/
// XXTEA with a dictionary of app-derived keys) and scores every candidate by
// how much it looks like a real VPN config (JSON object, links, SSH creds...).
// The best scoring candidate above the threshold is returned.
// ---------------------------------------------------------------------------

export class AutoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AutoError';
  }
}

const MAX_INPUT = 8 * 1024 * 1024;
const MAX_TEXT_DECODE = 4 * 1024 * 1024;
const MAX_DEPTH = 4;
const MAX_NODES = 140;
const MAX_CHILDREN = 10;
const MIN_HIT_SCORE = 45;
const TIME_BUDGET_MS = 4500;

const strictDecoder = new TextDecoder('utf-8', { fatal: true });

const LINK_RE =
  /\b(?:vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|snell|wireguard|wg|socks5?):\/\/[A-Za-z0-9@:._\-/?=&%+~#[\]]{4,}/i;
const SSH_RE =
  /\b([A-Za-z0-9_.\-]{2,32}):([^\s:@/]{1,64})@([A-Za-z0-9.\-]{4,64}):(\d{2,5})\b/;
const HOSTPORT_RE =
  /\b((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b/;

const CONFIG_KEYS = new Set(
  [
    'host', 'hostname', 'server', 'address', 'remote', 'ip', 'port', 'user', 'username',
    'password', 'pass', 'passwd', 'pwd', 'payload', 'sni', 'ssh', 'sshconfig', 'config',
    'configs', 'profiles', 'profile', 'v2ray', 'v2rayconfig', 'outbounds', 'remarks', 'uuid',
    'dns', 'tls', 'proxy', 'protocol', 'network', 'path', 'alpn', 'fingerprint', 'mode',
    'common', 'opts', 'name', 'note', 'notes', 'expiry', 'locked', 'configdata',
    'injectconfig', 'payloads', 'connect', 'proxyport', 'sshport', 'privatekey', 'pubkey',
    'cipher', 'encryption', 'method', 'id', 'flow', 'socks', 'http', 'obfs', 'hostheader',
    'configname', 'config_name', 'type', 'version',
  ].map((k) => k.toLowerCase())
);

const CORE_HINTS = [
  'httpinjector', 'httpi', 'ehi', 'ehil',
  'httpcustom', 'httpcustompro', 'hc',
  'sshc', 'sscustom', 'ssc',
  'netmod', 'netsyna', 'nm',
  'darktunnel', 'dark',
  'npvtunnel', 'npv', 'npvt', 'npvtsub',
  'hatunnel', 'hatunnelplus', 'hat',
  'socksip', 'sip',
  'tlstunnel', 'tls',
  'wyrhub', 'wyr', 'int',
  'renz', '7net', 'xhypher', 'tcx',
  'sandok', 'nur', 'tx', 'ultra',
  'noobdev', 'maya', 'roy', 'ar',
  'prince', 'bdnet', 'apnalite', 'hxt',
  'vpn', 'vpnconfig', 'config', 'lock', 'locked', 'key', 'secret',
  'password', 'admin', 'nicetrybuddygoon',
];

const GENERIC_KEYS = [
  'password', '123456', '12345678', '1234567890', 'qwerty', 'admin', 'secret',
  'abcdefghijklmnop', '0123456789abcdef', 'thisisakey123456', 'null', 'vpnkey',
];

let dictCache: { strings: Buffer[]; aes: Buffer[] } | null = null;

function padKey(name: string, len: number): Buffer {
  const raw = Buffer.from(name, 'utf8');
  const out = Buffer.alloc(len);
  raw.copy(out, 0, 0, Math.min(raw.length, len));
  return out;
}

function getDict(): { strings: Buffer[]; aes: Buffer[] } {
  if (dictCache) return dictCache;
  const strSet = new Map<string, Buffer>();
  const aesSet = new Map<string, Buffer>();

  const addStr = (s: string) => {
    if (!s || s.length < 2 || s.length > 64) return;
    const b = Buffer.from(s, 'utf8');
    const k = b.toString('hex');
    if (!strSet.has(k)) strSet.set(k, b);
  };
  const addAes = (b: Buffer) => {
    if (b.length !== 16 && b.length !== 24 && b.length !== 32) return;
    const k = b.toString('hex');
    if (!aesSet.has(k)) aesSet.set(k, b);
  };

  for (const name of CORE_HINTS) {
    const varieties = [name, name.toUpperCase(), name[0].toUpperCase() + name.slice(1)];
    for (const v of varieties) addStr(v);
    addStr(name + '123');
    addStr(name + '1234');
    addStr(name + 'key');
    addStr(name + '_key');
    addStr(name + '@123');

    const md5raw = crypto.createHash('md5').update(name).digest();
    const md5hex = Buffer.from(md5raw.toString('hex'), 'ascii');
    const sha = crypto.createHash('sha256').update(name).digest();
    addStr(md5raw.toString('hex'));
    addStr(md5raw.toString('hex').slice(0, 16));
    addStr(sha.toString('hex'));
    addStr(sha.toString('hex').slice(0, 16));

    addAes(md5raw);
    addAes(md5hex);
    addAes(sha);
    addAes(padKey(name, 16));
    addAes(padKey(name, 32));
    addAes(Buffer.from(name, 'utf8'));
    addAes(Buffer.from(name.toUpperCase(), 'utf8'));
  }

  for (const g of GENERIC_KEYS) {
    addStr(g);
    addAes(padKey(g, 16));
    addAes(padKey(g, 32));
    addAes(crypto.createHash('md5').update(g).digest());
    addAes(Buffer.from(crypto.createHash('md5').update(g).digest('hex'), 'ascii'));
    addAes(crypto.createHash('sha256').update(g).digest());
  }

  dictCache = {
    strings: [...strSet.values()],
    aes: [...aesSet.values()],
  };
  return dictCache;
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

function countConfigKeys(parsed: any): number {
  let hits = 0;
  const visited = new Set<any>();
  const walk = (obj: any, depth: number): void => {
    if (hits >= 20 || depth > 4 || obj === null || typeof obj !== 'object') return;
    if (visited.has(obj)) return;
    visited.add(obj);
    if (Array.isArray(obj)) {
      for (const item of obj.slice(0, 40)) walk(item, depth + 1);
      return;
    }
    for (const [k, v] of Object.entries(obj).slice(0, 120)) {
      const lk = k.toLowerCase();
      if (CONFIG_KEYS.has(lk)) hits += 1;
      else if (CONFIG_KEYS.has(lk.replace(/[_\-\s]/g, ''))) hits += 1;
      if (v && typeof v === 'object') walk(v, depth + 1);
    }
  };
  walk(parsed, 0);
  return hits;
}

export interface BufferScore {
  score: number;
  parsed: any | null;
  text: string | null;
}

export function scoreBuffer(buf: Buffer): BufferScore {
  if (!buf.length) return { score: 0, parsed: null, text: null };
  let text: string;
  try {
    text = strictDecoder.decode(buf);
  } catch {
    return { score: 0, parsed: null, text: null };
  }
  const sampleLen = Math.min(text.length, 4096);
  let ctrl = 0;
  for (let i = 0; i < sampleLen; i++) {
    const c = text.charCodeAt(i);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xfffd) ctrl++;
  }
  if (ctrl > Math.max(2, sampleLen * 0.02)) return { score: 0, parsed: null, text: null };

  const trimmed = text.replace(/^\uFEFF/, '').replace(/\u0000+$/, '').trim();
  let score = 8 + Math.min(6, text.length / 400);
  let parsed: any = null;

  if (
    (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
    (trimmed.startsWith('[') && trimmed.endsWith(']'))
  ) {
    try {
      parsed = JSON.parse(trimmed.length <= 2 * 1024 * 1024 ? trimmed : trimmed.slice(0, 2 * 1024 * 1024));
      if (parsed !== null && typeof parsed === 'object') {
        score += 55;
        const keyHits = countConfigKeys(parsed);
        score += Math.min(45, keyHits * 5);
      } else {
        parsed = null;
      }
    } catch {
      parsed = null;
    }
  }

  const head = text.length <= 65536 ? text : text.slice(0, 65536);
  if (parsed === null) {
    if (LINK_RE.test(head)) score += 30;
    if (SSH_RE.test(head)) score += 22;
    if (HOSTPORT_RE.test(head)) score += 8;
    const low = head.toLowerCase();
    const words = ['host', 'server', 'port', 'username', 'password', 'payload', 'sni', 'ssh', 'v2ray', 'config', 'uuid', 'socks'];
    let w = 0;
    for (const word of words) if (low.includes(word)) w++;
    score += Math.min(15, w * 3);
  } else {
    const serialized = JSON.stringify(parsed);
    if (serialized.length <= 200000) {
      if (LINK_RE.test(serialized)) score += 20;
      if (SSH_RE.test(serialized)) score += 15;
    }
  }

  return { score, parsed, text };
}

// ---------------------------------------------------------------------------
// Transforms
// ---------------------------------------------------------------------------

function xorRepeating(buf: Buffer, key: Buffer): Buffer {
  const out = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ key[i % key.length];
  return out;
}

function rc4(key: Buffer, data: Buffer): Buffer {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i++) S[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i++) {
    j = (j + S[i] + key[i % key.length]) & 255;
    const t = S[i];
    S[i] = S[j];
    S[j] = t;
  }
  const out = Buffer.allocUnsafe(data.length);
  let i = 0;
  j = 0;
  for (let k = 0; k < data.length; k++) {
    i = (i + 1) & 255;
    j = (j + S[i]) & 255;
    const t = S[i];
    S[i] = S[j];
    S[j] = t;
    out[k] = data[k] ^ S[(S[i] + S[j]) & 255];
  }
  return out;
}

function looksTextFast(buf: Buffer): boolean {
  const n = Math.min(buf.length, 256);
  if (!n) return false;
  let ok = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) ok++;
  }
  return ok / n > 0.85;
}

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32decode(text: string): Buffer | null {
  const clean = text.trim().replace(/=+$/, '').toUpperCase();
  if (clean.length < 8 || !/^[A-Z2-7]+$/.test(clean)) return null;
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
      if (out.length > MAX_INPUT) return null;
    }
  }
  return out.length >= 4 ? Buffer.from(out) : null;
}

function tryZipEntries(buf: Buffer): Buffer[] {
  if (buf.length < 30 || buf.readUInt32LE(0) !== 0x04034b50) return [];
  const out: Buffer[] = [];
  let pos = 0;
  let count = 0;
  while (pos + 30 <= buf.length && count < 12) {
    if (buf.readUInt32LE(pos) !== 0x04034b50) break;
    const flags = buf.readUInt16LE(pos + 6);
    const method = buf.readUInt16LE(pos + 8);
    const compSize = buf.readUInt32LE(pos + 18);
    const nameLen = buf.readUInt16LE(pos + 26);
    const extraLen = buf.readUInt16LE(pos + 28);
    const dataStart = pos + 30 + nameLen + extraLen;
    if (flags & 0x08 || compSize === 0) break;
    if (dataStart + compSize > buf.length) break;
    const chunk = buf.subarray(dataStart, dataStart + compSize);
    try {
      if (method === 0) {
        out.push(Buffer.from(chunk));
      } else if (method === 8) {
        out.push(zlib.inflateRawSync(chunk, { maxOutputLength: MAX_INPUT }));
      }
    } catch {
      // skip bad entry
    }
    pos = dataStart + compSize;
    count++;
  }
  return out;
}

interface BufNode {
  buf: Buffer;
  chain: string[];
  depth: number;
  score: number;
}

function makeNode(buf: Buffer, chain: string[], depth: number): BufNode {
  return { buf, chain, depth, score: scoreBuffer(buf).score };
}

function expand(node: BufNode, deadline: number): BufNode[] {
  const { buf, depth } = node;
  const children: BufNode[] = [];
  const seen = new Set<string>([buf.toString('hex')]);
  let text: string | null = null;

  const add = (b: Buffer | null | undefined, label: string, force = false): void => {
    if (!b || !b.length || b.length > MAX_INPUT) return;
    if (Date.now() > deadline) return;
    const key = b.toString('hex');
    if (seen.has(key)) return;
    seen.add(key);
    const sc = scoreBuffer(b).score;
    if (!force && sc < 15 && !looksTextFast(b)) return;
    children.push(makeNode(b, [...node.chain, label], depth + 1));
  };

  if (buf.length <= MAX_TEXT_DECODE) {
    try {
      text = toUtf8Strict(buf);
    } catch {
      text = null;
    }
  }

  if (text !== null) {
    const t = text.trim();
    const schemeMatch = /^([a-z][a-z0-9+.\-]{0,24}):\/\//i.exec(t);
    if (schemeMatch) {
      const rest = t.slice(schemeMatch[0].length).trim();
      if (rest) add(Buffer.from(rest, 'utf8'), `strip:${schemeMatch[1]}://`, true);
    }
    if (t.startsWith('data:') && t.includes('base64,')) {
      add(Buffer.from(t.slice(t.indexOf('base64,') + 7), 'utf8'), 'strip:data-uri', true);
    }
    if (t.includes('%') && t.length <= 1024 * 1024) {
      try {
        const dec = decodeURIComponent(t);
        if (dec !== t) add(Buffer.from(dec, 'utf8'), 'url-decode', true);
      } catch {
        // ignore malformed escapes
      }
    }
    const compact = t.replace(/\s+/g, '');
    if (compact.length >= 8) {
      const b64 = b64decodeStrict(compact);
      if (b64 && b64.length >= 4) add(b64, 'base64', true);
      if (compact.includes('-') || compact.includes('_')) {
        const b64u = b64decodeStrict(compact.replace(/-/g, '+').replace(/_/g, '/'));
        if (b64u && b64u.length >= 4) add(b64u, 'base64url', true);
      }
      if (isValidHex(compact)) {
        const hb = Buffer.from(compact, 'hex');
        if (hb.length >= 4) add(hb, 'hex', true);
      }
      const b32 = b32decode(compact);
      if (b32) add(b32, 'base32', true);
    }
  }

  if (text !== null && depth <= 1 && text.length >= 8 && text.length <= 2 * 1024 * 1024) {
    const rev = [...text.trim()].reverse().join('');
    add(Buffer.from(rev, 'utf8'), 'reverse', true);
  }

  if (buf.length >= 2) {
    for (const [label, fn] of [
      ['inflate', zlib.inflateSync],
      ['gunzip', zlib.gunzipSync],
      ['inflateRaw', zlib.inflateRawSync],
    ] as const) {
      try {
        const out = (fn as (b: Buffer, o: { maxOutputLength: number }) => Buffer)(buf, {
          maxOutputLength: MAX_INPUT,
        });
        if (out && out.length) add(out, label, true);
      } catch {
        // not this compression format
      }
    }
  }

  const zipEntries = tryZipEntries(buf);
  for (let i = 0; i < zipEntries.length; i++) {
    add(zipEntries[i], `zip[${i}]`, true);
  }

  if (depth <= 1 && buf.length >= 8 && buf.length <= 256 * 1024 && Date.now() <= deadline) {
    const dict = getDict();

    // Single-byte XOR (only for small blobs)
    if (buf.length <= 16 * 1024) {
      for (let k = 1; k < 256; k++) {
        const head = Buffer.allocUnsafe(Math.min(buf.length, 64));
        for (let i = 0; i < head.length; i++) head[i] = buf[i] ^ k;
        if (!looksTextFast(head)) continue;
        const cand = Buffer.allocUnsafe(buf.length);
        for (let i = 0; i < buf.length; i++) cand[i] = buf[i] ^ k;
        add(cand, `xor:0x${k.toString(16).padStart(2, '0')}`);
      }
    }

    // Repeating-key XOR + RC4 with dictionary strings
    const keyLimit = buf.length <= 64 * 1024 ? dict.strings.length : Math.min(24, dict.strings.length);
    for (let ki = 0; ki < keyLimit; ki++) {
      const key = dict.strings[ki];
      const head = Buffer.allocUnsafe(Math.min(buf.length, 64));
      for (let i = 0; i < head.length; i++) head[i] = buf[i] ^ key[i % key.length];
      if (looksTextFast(head)) {
        const cand = xorRepeating(buf, key);
        add(cand, `xor-key:${key.toString('utf8').slice(0, 20)}`);
      }
    }
    if (buf.length <= 64 * 1024) {
      for (const key of dict.strings) {
        const cand = rc4(key, buf);
        if (looksTextFast(cand)) add(cand, `rc4:${key.toString('utf8').slice(0, 20)}`);
      }
    }

    // AES-ECB / AES-CBC with dictionary keys
    if (buf.length % 16 === 0 && buf.length <= 128 * 1024) {
      const maxKeys =
        buf.length <= 8 * 1024 ? dict.aes.length : buf.length <= 64 * 1024 ? 180 : 40;
      for (let ki = 0; ki < maxKeys; ki++) {
        const key = dict.aes[ki];
        try {
          const raw = pkcs7UnpadStrict(aesEcbDecryptRaw(buf, key), 16);
          if (raw.length >= 4 && looksTextFast(raw)) add(raw, `aes-ecb:${key.length * 8}`);
        } catch {
          // wrong key / padding
        }
        try {
          const iv = Buffer.alloc(16);
          const raw = pkcs7UnpadStrict(aesCbcDecryptRaw(buf, key, iv), 16);
          if (raw.length >= 4 && looksTextFast(raw)) add(raw, `aes-cbc:${key.length * 8}`);
        } catch {
          // wrong key / padding
        }
        if (key.length >= 16) {
          try {
            const raw = pkcs7UnpadStrict(aesCbcDecryptRaw(buf, key, key.subarray(0, 16)), 16);
            if (raw.length >= 4 && looksTextFast(raw)) add(raw, `aes-cbc-ivkey:${key.length * 8}`);
          } catch {
            // wrong key / padding
          }
        }
      }
    }

    // XXTEA with dictionary keys
    if (buf.length % 4 === 0 && buf.length <= 64 * 1024) {
      const maxKeys = buf.length <= 16 * 1024 ? dict.aes.length : 80;
      for (let ki = 0; ki < maxKeys; ki++) {
        try {
          const key = dict.aes[ki].subarray(0, 16);
          const raw = xxteaDecrypt(buf, key);
          if (raw.length >= 4 && looksTextFast(raw)) add(raw, 'xxtea');
        } catch {
          // ignore
        }
      }
    }
  }

  // Rank + cap children
  children.sort((a, b) => b.score - a.score);
  const forced = children.filter((c) => c.chain.length && /^(base64|hex|base32|inflate|gunzip|inflateRaw|zip|strip|reverse|url)/.test(c.chain[c.chain.length - 1]));
  const rest = children.filter((c) => !forced.includes(c));
  const picked = [...forced.slice(0, 6), ...rest.slice(0, MAX_CHILDREN)].slice(0, MAX_CHILDREN + 4);
  return picked;
}

export interface AutoHit {
  buffer: Buffer;
  text: string | null;
  parsed: any | null;
  score: number;
  chain: string[];
}

const memo = new WeakMap<Buffer, AutoHit | null>();

export function autoUnpack(data: Buffer): AutoHit | null {
  if (memo.has(data)) return memo.get(data) ?? null;

  const deadline = Date.now() + TIME_BUDGET_MS;
  const root: BufNode = makeNode(data, [], 0);
  const queue: BufNode[] = [root];
  const seen = new Set<string>([data.toString('hex').slice(0, 512) + ':' + data.length]);
  let best: AutoHit | null = null;
  let visited = 0;

  while (queue.length && visited < MAX_NODES && Date.now() <= deadline) {
    const node = queue.shift() as BufNode;
    visited++;
    const sc = scoreBuffer(node.buf);
    if (sc.score >= MIN_HIT_SCORE && (!best || sc.score > best.score)) {
      best = {
        buffer: node.buf,
        text: sc.text,
        parsed: sc.parsed,
        score: sc.score,
        chain: node.chain,
      };
      if (best.score >= 140) break;
    }
    if (node.depth >= MAX_DEPTH) continue;
    for (const child of expand(node, deadline)) {
      const sig = child.buf.toString('hex').slice(0, 512) + ':' + child.buf.length;
      if (seen.has(sig)) continue;
      seen.add(sig);
      queue.push(child);
    }
  }

  memo.set(data, best);
  return best;
}

export function autoDecrypt(data: Buffer): Record<string, any> {
  const hit = autoUnpack(data);
  if (!hit) {
    throw new AutoError('لم يتم التعرّف على الصيغة تلقائيًا — لا يوجد محتوى قابل للفك');
  }
  const protection = hit.chain.length ? `auto:${hit.chain.join(' > ')}` : 'auto:plain';
  return {
    format: 'auto',
    protection,
    auto_chain: hit.chain,
    config: hit.parsed !== null && typeof hit.parsed === 'object'
      ? hit.parsed
      : { decrypted: hit.text || '' },
  };
}
