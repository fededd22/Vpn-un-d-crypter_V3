import zlib from 'node:zlib';
import { b64decodeStrict, isValidHex } from './cryptoUtils.js';

const LINK_RE =
  /\b(?:vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|snell|wireguard|wg|socks5?):\/\/[A-Za-z0-9@:._\-/?=&%+~#\[\]]{4,}/gi;
const SSH_RE = /\b([A-Za-z0-9_.\-]{2,32}):([^\s:@/]{1,64})@([A-Za-z0-9.\-]{4,64}):(\d{2,5})\b/g;
const HOSTPORT_RE = /\b((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b/g;
const SNI_RE = /(?:sni|host|server_name)\s*[:=]\s*([A-Za-z0-9.\-]{4,64})/gi;
const PRINTABLE_RE = /[\x20-\x7e\r\n\t]{8,}/g;
const IP_PORT_LINE_RE =
  /^(?:([^:@\s]+):([^@\s]+)@)?(\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9.\-]+):(\d{2,5})$/;

const PAYLOAD_HINTS = ['connect ', 'http/1.', 'host:', '[crlf]', '[lf]', 'get /', 'post /', 'ssh '];

function plausibleLink(link: string): boolean {
  const idx = link.indexOf('://');
  if (idx < 0) return false;
  const body = link.slice(idx + 3);
  return body.includes('.') || body.includes(':') || body.includes('@');
}

export function tryB64(blob: Buffer): Buffer | null {
  if (blob.length < 8) return null;
  const text = blob.toString('latin1').trim();
  if (text.length < 8) return null;
  const out = b64decodeStrict(text);
  return out && out.length >= 8 ? out : null;
}

export function tryHex(blob: Buffer): Buffer | null {
  const text = blob.toString('latin1').replace(/\s+/g, '');
  if (text.length < 16 || !isValidHex(text)) return null;
  const out = Buffer.from(text, 'hex');
  return out.length >= 8 ? out : null;
}

const MAX_DECODE_OUTPUT_BYTES = 8 * 1024 * 1024;
const MAX_TOTAL_DECODED_BYTES = 16 * 1024 * 1024;

export function tryCompress(blob: Buffer): Buffer | null {
  const opts = { maxOutputLength: MAX_DECODE_OUTPUT_BYTES };
  const fns = [
    (b: Buffer) => zlib.inflateSync(b, opts),
    (b: Buffer) => zlib.gunzipSync(b, opts),
    (b: Buffer) => zlib.inflateRawSync(b, opts),
  ];
  for (const fn of fns) {
    try {
      const out = fn(blob);
      if (out && out.length) return out;
    } catch {
      continue;
    }
  }
  return null;
}

function looksText(blob: Buffer): boolean {
  if (!blob.length) return false;
  const sampleLen = Math.min(512, blob.length);
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = blob[i];
    if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) printable++;
  }
  return printable / Math.max(1, sampleLen) > 0.85;
}

function safeDecodeUriComponent(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

export function deepDecode(
  data: Buffer,
  depth = 0,
  budget = { left: 64, totalBytes: 0 }
): Buffer[] {
  if (depth > 4 || budget.left <= 0 || budget.totalBytes >= MAX_TOTAL_DECODED_BYTES) return [];
  budget.left -= 1;
  budget.totalBytes += data.length;
  const results: Buffer[] = [data];

  if (!looksText(data)) {
    for (const fn of [tryCompress, tryB64]) {
      if (budget.left <= 0 || budget.totalBytes >= MAX_TOTAL_DECODED_BYTES) break;
      const sub = fn(data);
      if (sub && !sub.equals(data)) {
        results.push(...deepDecode(sub, depth + 1, budget));
      }
    }
  } else {
    const text = data.toString('utf8').trim();
    const urlDecoded = safeDecodeUriComponent(text);
    if (urlDecoded !== text && budget.totalBytes < MAX_TOTAL_DECODED_BYTES) {
      results.push(...deepDecode(Buffer.from(urlDecoded, 'utf8'), depth + 1, budget));
    }
    const textBuf = Buffer.from(text, 'utf8');
    for (const fn of [tryB64, tryHex, tryCompress]) {
      if (budget.left <= 0 || budget.totalBytes >= MAX_TOTAL_DECODED_BYTES) break;
      const sub = fn(textBuf);
      if (sub && !sub.equals(textBuf)) {
        results.push(...deepDecode(sub, depth + 1, budget));
      }
    }
  }
  return results;
}

function walkStrings(obj: any, path = '', out: Array<[string, string]> = []): Array<[string, string]> {
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => walkStrings(v, `${path}[${i}]`, out));
  } else if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      walkStrings(v, path ? `${path}.${k}` : k, out);
    }
  } else if (typeof obj === 'string') {
    out.push([path, obj]);
  }
  return out;
}

function extractIpPortLists(blobs: Buffer[]): Array<Record<string, any>> {
  const found: Array<Record<string, any>> = [];
  const seen = new Set<string>();
  for (const blob of blobs) {
    if (!looksText(blob)) continue;
    for (const rawLine of blob.toString('utf8').split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const m = IP_PORT_LINE_RE.exec(line);
      if (!m || seen.has(line)) continue;
      seen.add(line);
      found.push({
        raw: line,
        host: m[3],
        port: parseInt(m[4], 10),
        user: m[1] || null,
        password: m[2] || null,
      });
      if (found.length >= 200) return found;
    }
  }
  return found;
}

export interface Findings {
  links: string[];
  ssh: Array<{ host: string; port: number; user: string; password: string }>;
  hosts: Array<{ host: string; port: number }>;
  sni: string[];
  payloads: string[];
  ssl: Array<Record<string, any>>;
}

export function extract(data: Buffer, parsed: any = null): Findings {
  const blobs = deepDecode(data);
  const strings: Array<[string, string]> = [];
  if (parsed !== null && parsed !== undefined) {
    walkStrings(parsed, '', strings);
  }
  for (const blob of blobs) {
    const latin = blob.toString('latin1');
    const matches = latin.match(PRINTABLE_RE);
    if (matches) {
      for (const chunk of matches) {
        strings.push(['', chunk]);
      }
    }
  }

  const links: string[] = [];
  const ssh: Array<{ host: string; port: number; user: string; password: string }> = [];
  const hosts: Array<{ host: string; port: number }> = [];
  const snis: string[] = [];
  const payloads: string[] = [];
  const seenLinks = new Set<string>();
  const seenSsh = new Set<string>();
  const seenHosts = new Set<string>();
  const seenSni = new Set<string>();
  const seenPayload = new Set<string>();

  for (const [, text] of strings) {
    for (const m of text.matchAll(LINK_RE)) {
      const link = m[0];
      if (!plausibleLink(link) || seenLinks.has(link)) continue;
      seenLinks.add(link);
      links.push(link);
    }
    for (const m of text.matchAll(SSH_RE)) {
      const [, user, pwd, host, port] = m;
      const key = `${user}|${host}|${port}`;
      if (seenSsh.has(key)) continue;
      seenSsh.add(key);
      ssh.push({ host, port: parseInt(port, 10), user, password: pwd });
    }
    for (const m of text.matchAll(HOSTPORT_RE)) {
      const [, host, port] = m;
      const key = `${host}|${port}`;
      if (seenHosts.has(key)) continue;
      if (/^\d+$/.test(host.replace(/\./g, '')) && host.length < 7) continue;
      seenHosts.add(key);
      hosts.push({ host, port: parseInt(port, 10) });
    }
    for (const m of text.matchAll(SNI_RE)) {
      const sni = m[1];
      if (seenSni.has(sni)) continue;
      seenSni.add(sni);
      snis.push(sni);
    }
    const low = text.toLowerCase();
    if (
      PAYLOAD_HINTS.some((h) => low.includes(h)) &&
      text.length < 4000 &&
      !seenPayload.has(text)
    ) {
      seenPayload.add(text);
      payloads.push(text);
    }
  }

  payloads.sort((a, b) => b.length - a.length);
  return {
    links,
    ssh: ssh.slice(0, 40),
    hosts: hosts.slice(0, 40),
    sni: snis.slice(0, 20),
    payloads: payloads.slice(0, 5),
    ssl: extractIpPortLists(blobs),
  };
}

export function tryJson(text: string): any {
  const t = text.trim();
  if (!t.startsWith('{') && !t.startsWith('[')) return null;
  try {
    return JSON.parse(t);
  } catch {
    return null;
  }
}
