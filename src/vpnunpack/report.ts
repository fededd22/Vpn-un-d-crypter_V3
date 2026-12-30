import { finalize, type FinalResult } from './finalize.js';
import type { AnalysisResult } from './engine.js';

const HOST_KEY = /(host|hostname|server|address|remote)$/i;
const PORT_KEY = /port$/i;
const USER_KEY = /(username|user|login|account)$/i;
const PASS_KEY = /(^|\.)(password|passwd|pwd|pass)$|[a-z]Password$|_password$/i;
const LOCK_FLAG = /(block|lock|is[A-Z]|enabled)/i;
const PAYLOAD_KEY = /payload/i;
const SNI_KEY = /(sni|servername|hostname)$/i;
const NAME_KEY = /(^|\.)(name|configname|config_name|title)$/i;
const PROXY_KEY = /(^|\.)(proxy|proxyhost|remoteproxy|httpproxy)$/i;
const NON_SERVER_KEY = /(proxy|dns|dnstt|squid|listen|local|bind|udpgw|ntp|stun|check|update|bug|resolver|gateway|socks|httpproxy|redirect|fallback|speedtest)/i;
const PRIMARY_SSH_PATHS = /(?:^|\.)(sshconfig|configssh)\./i;
const HOSTLIKE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DUMMY_IPS = new Set(['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '127.0.0.1', '0.0.0.0', 'localhost']);

function isValidPort(v: any): boolean {
  const s = String(v ?? '').trim();
  if (!/^\d+$/.test(s)) return false;
  const n = Number(s);
  return n > 0 && n < 65536;
}

function isValidPortOrRange(v: any): boolean {
  const s = String(v ?? '').trim();
  if (isValidPort(s)) return true;
  const m = /^(\d{1,5})-(\d{1,5})$/.exec(s);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return a > 0 && a < 65536 && b > 0 && b < 65536 && a <= b;
}

function isDummyHost(v: any): boolean {
  return DUMMY_IPS.has(String(v ?? '').trim().toLowerCase());
}

function flatten(obj: any, prefix = '', out: Array<[string, any]> = []): Array<[string, any]> {
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => flatten(v, `${prefix}[${i}]`, out));
  } else if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      flatten(v, prefix ? `${prefix}.${k}` : k, out);
    }
  } else if (typeof obj === 'string' || typeof obj === 'number') {
    if (String(obj).trim()) out.push([prefix, obj]);
  }
  return out;
}

function first(
  fields: Array<[string, any]>,
  pattern: RegExp,
  pred?: (v: any, path: string) => boolean
): [string | null, any] {
  for (const [path, value] of fields) {
    const leaf = path.split('.').pop() || '';
    if (pattern.test(leaf) || pattern.test(path)) {
      if (!pred || pred(value, path)) return [path, value];
    }
  }
  return [null, null];
}

function findSiblingPort(fields: Array<[string, any]>, hostPath: string): string | number | null {
  const lastDot = hostPath.lastIndexOf('.');
  const parent = lastDot >= 0 ? hostPath.slice(0, lastDot) : '';
  const hostLeaf = (lastDot >= 0 ? hostPath.slice(lastDot + 1) : hostPath).toLowerCase();

  // First try matching prefix port (e.g. configHost -> configPort, sshHost -> sshPort)
  const prefixBase = hostLeaf.replace(/(host|hostname|server|address|remote)$/, '');
  let fallback: string | number | null = null;
  for (const [p, v] of fields) {
    const pDot = p.lastIndexOf('.');
    if ((pDot >= 0 ? p.slice(0, pDot) : '') !== parent) continue;
    const leaf = (pDot >= 0 ? p.slice(pDot + 1) : p).toLowerCase();
    if (!leaf.endsWith('port') || !isValidPort(v)) continue;
    if (NON_SERVER_KEY.test(leaf) && !NON_SERVER_KEY.test(hostLeaf)) continue;
    if (prefixBase && leaf === `${prefixBase}port`) return v;
    if (leaf === 'port' || leaf === 'sshport' || leaf === 'ssh_port') return v;
    if (fallback === null) fallback = v;
  }
  return fallback;
}

function parseSshPortValue(raw: string): number | string | null {
  const s = raw.trim();
  if (/^\d{1,5}$/.test(s)) {
    const n = Number(s);
    return n > 0 && n < 65536 ? n : null;
  }
  if (isValidPortOrRange(s)) return s;
  return null;
}

function parseSshField(
  raw: any
): { host: string; port: number | string | null; user: string | null; password: string | null } | null {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return null;
  // Format 1: host:port@user:pass (supports port ranges like 1-65535)
  let m = /^([A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5}(?:-\d{1,5})?)@([^:@\s]+):(.+)$/.exec(s);
  if (m) {
    return { host: m[1], port: parseSshPortValue(m[2]), user: m[3], password: m[4] };
  }
  // Format 2: user:port@host:pass (used in HC selftest / older HC)
  m = /^([^:@\s]+):(\d{1,5}(?:-\d{1,5})?)@([A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(.+)$/.exec(s);
  if (m) {
    return { host: m[3], port: parseSshPortValue(m[2]), user: m[1], password: m[4] };
  }
  // Format 3: user:pass@host:port
  m = /^([^:@\s]+):([^@\s]+)@([A-Za-z0-9][-A-Za-z0-9.]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5}(?:-\d{1,5})?)$/.exec(s);
  if (m) {
    return { host: m[3], port: parseSshPortValue(m[4]), user: m[1], password: m[2] };
  }
  return null;
}

function escapeHtml(value: any): string {
  if (value === null || value === undefined) return '—';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export interface Summary {
  app: string;
  protection: string;
  name: string | null;
  server: string | null;
  port: string | number | null;
  user: string | null;
  password: string | null;
  uuid?: string | null;
  flow?: string | null;
  encryption?: string | null;
  payload: string | null;
  sni: string | null;
  proxy: string | null;
  protocol?: string | null;
  host_header?: string | null;
  path?: string | null;
  network?: string | null;
  security?: string | null;
  fingerprint?: string | null;
  alpn?: string | null;
  links: string[];
  ssh: Array<{ host: string; port: number; user: string; password: string }>;
  servers: Array<{ host: string; port: number }>;
  socks: Array<Record<string, any>>;
  notes: string[];
  final: FinalResult;
}

function getObjCaseInsensitive(obj: any, ...names: string[]): any {
  if (!obj || typeof obj !== 'object') return undefined;
  const lowerMap = new Map<string, any>();
  for (const [k, v] of Object.entries(obj)) {
    lowerMap.set(k.toLowerCase(), v);
  }
  for (const name of names) {
    const val = lowerMap.get(name.toLowerCase());
    if (val !== undefined && val !== null && String(val).trim() !== '') return val;
  }
  return undefined;
}

export function buildSummary(analysis: AnalysisResult): Summary {
  const result = analysis.result || {};
  const findings = analysis.findings || { links: [], ssh: [], hosts: [], sni: [], payloads: [], ssl: [] };
  const configFields = flatten(result.config !== undefined ? result.config : result);
  const lockedFields: Array<[string, any]> = [];
  if (result.decryptedLockedConfig) {
    flatten(result.decryptedLockedConfig, 'locked', lockedFields);
  }
  // Prefer decryptedLockedConfig fields over outer config fields when both exist
  const fields = [...lockedFields, ...configFields];

  const summary: Summary = {
    app: analysis.format_label,
    protection: result.protection || '—',
    name: null,
    server: null,
    port: null,
    user: null,
    password: null,
    uuid: null,
    flow: null,
    encryption: null,
    payload: null,
    sni: null,
    proxy: null,
    links: (findings.links || []).slice(0, 10),
    ssh: (findings.ssh || []).slice(0, 10),
    servers: (findings.hosts || []).slice(0, 10),
    socks: (findings.ssl || []).slice(0, 10),
    notes: [],
    final: { configs: [], links: [], notes: [], xray: null },
  };

  const [, name] = first(configFields, NAME_KEY);
  const [, lockedName] = first(lockedFields, NAME_KEY);
  if (lockedName || name) summary.name = String(lockedName || name).slice(0, 120);

  // 1. Explicitly check Dark Tunnel SSH config objects (decrypted inner first, then outer)
  const sshObjects = [
    result.decryptedLockedConfig?.DecryptedInnerConfig?.SshConfig,
    result.decryptedLockedConfig?.DecryptedInnerConfig?.sshConfig,
    result.decryptedLockedConfig?.DecryptedInnerConfig?.Config?.SshConfig,
    result.decryptedLockedConfig?.DecryptedInnerConfig?.Config?.sshConfig,
    result.config?.sshConfig,
    result.config?.SshConfig,
  ].filter((o) => o && typeof o === 'object');

  for (const sshObj of sshObjects) {
    const h = getObjCaseInsensitive(sshObj, 'host', 'hostname', 'server', 'address');
    if (h && HOSTLIKE.test(String(h).trim()) && !isDummyHost(h)) {
      summary.server = String(h).trim();
      const p = getObjCaseInsensitive(sshObj, 'port', 'sshPort', 'serverPort');
      if (isValidPort(p)) summary.port = Number(p);
      const u = getObjCaseInsensitive(sshObj, 'username', 'user', 'login');
      if (u) summary.user = String(u);
      const pw = getObjCaseInsensitive(sshObj, 'password', 'pass', 'pwd');
      if (pw && !String(pw).toLowerCase().startsWith('hex:')) summary.password = String(pw);
      break;
    }
  }

  // 2. Check SSC CONFIGS[0] or HC sshField
  if (!summary.server && result.config && typeof result.config === 'object') {
    const parsedSshField = parseSshField((result.config as any).sshField);
    if (parsedSshField && !isDummyHost(parsedSshField.host)) {
      summary.server = parsedSshField.host;
      if (parsedSshField.port && isValidPortOrRange(parsedSshField.port)) {
        summary.port = parsedSshField.port;
      }
      if (parsedSshField.user && !summary.user) summary.user = parsedSshField.user;
      if (parsedSshField.password && !summary.password) summary.password = parsedSshField.password;
    }
  }

  // 3. Prioritized flattened field search:
  //    a) non-dummy host under primary SSH path
  //    b) non-dummy host outside proxy/dns/listen/local keys
  //    c) non-dummy host anywhere
  //    d) dummy host outside proxy/dns/listen/local keys
  //    e) any matching host (last resort)
  if (!summary.server) {
    const isHost = (v: any) => HOSTLIKE.test(String(v).trim());
    const candidates: Array<[string | null, any]> = [
      first(fields, HOST_KEY, (v, p) => PRIMARY_SSH_PATHS.test(p) && isHost(v) && !isDummyHost(v)),
      first(fields, HOST_KEY, (v, p) => !NON_SERVER_KEY.test(p) && isHost(v) && !isDummyHost(v)),
      first(fields, HOST_KEY, (v) => isHost(v) && !isDummyHost(v)),
      first(fields, HOST_KEY, (v, p) => !NON_SERVER_KEY.test(p) && isHost(v)),
      first(fields, HOST_KEY, (v) => isHost(v)),
    ];
    for (const [hostPath, host] of candidates) {
      if (host && hostPath) {
        summary.server = String(host).trim();
        const siblingPort = findSiblingPort(fields, hostPath);
        if (siblingPort !== null) summary.port = siblingPort;
        break;
      }
    }
  }

  // Fallback to extracted SSH credentials or host:port findings (preferring non-dummy hosts)
  if (!summary.server && summary.ssh.length) {
    const realSsh = summary.ssh.find((s) => !isDummyHost(s.host)) || summary.ssh[0];
    summary.server = realSsh.host;
    summary.port = summary.port || realSsh.port;
    summary.user = summary.user || realSsh.user;
    summary.password = summary.password || realSsh.password;
  }
  if (!summary.server && summary.servers.length) {
    const realSrv = summary.servers.find((s) => !isDummyHost(s.host)) || summary.servers[0];
    summary.server = realSrv.host;
    summary.port = summary.port || realSrv.port;
  }

  // Pick port only from non-proxy/non-dns fields first when not paired with host
  if (summary.port === null) {
    const [, nonProxyPort] = first(
      fields,
      PORT_KEY,
      (v, p) => !NON_SERVER_KEY.test(p) && isValidPort(v)
    );
    if (nonProxyPort) {
      summary.port = nonProxyPort;
    } else {
      const [, anyPort] = first(fields, PORT_KEY, (v) => isValidPort(v));
      if (anyPort) summary.port = anyPort;
    }
  }

  if (!summary.user) {
    const [, user] = first(
      fields,
      USER_KEY,
      (v, p) => !NON_SERVER_KEY.test(p) && String(v).length < 64
    );
    if (user) summary.user = String(user);
  }
  if (!summary.password) {
    const pwdCandidates = fields.filter(
      ([p]) => !LOCK_FLAG.test(p.split('.').pop() || '') && !NON_SERVER_KEY.test(p)
    );
    const [, pwd] = first(
      pwdCandidates,
      PASS_KEY,
      (v) =>
        typeof v !== 'boolean' &&
        String(v).length < 128 &&
        !String(v).toLowerCase().startsWith('hex:') &&
        !['true', 'false', 'lock', 'block'].some((w) => String(v).toLowerCase().includes(w))
    );
    if (pwd) summary.password = String(pwd);
  }

  // Fallback UUID lookup for VLESS/VMess even if config isn't standard outbounds JSON
  const [, foundUuid] = first(
    fields,
    /(^|\.)(uuid|id)$/i,
    (v) => UUID_RE.test(String(v).trim())
  );
  if (foundUuid) summary.uuid = String(foundUuid).trim();

  const [, payload] = first(fields, PAYLOAD_KEY, (v) => String(v).length > 8);
  if (payload) summary.payload = String(payload);

  const [, sni] = first(fields, SNI_KEY, (v) => HOSTLIKE.test(String(v).trim()));
  if (sni) summary.sni = String(sni).trim();

  const [proxyPath, proxy] = first(fields, PROXY_KEY, (v) => HOSTLIKE.test(String(v).trim()));
  if (proxy && proxyPath) {
    const proxyPort = findSiblingPort(fields, proxyPath);
    summary.proxy = proxyPort ? `${String(proxy).trim()}:${proxyPort}` : String(proxy).trim();
  }

  const decrypted =
    result.config && typeof result.config === 'object' ? result.config.decrypted : null;
  if (
    typeof decrypted === 'string' &&
    decrypted.trim() &&
    /^[a-z][a-z0-9+.-]*:\/\//i.test(decrypted.trim())
  ) {
    summary.links = [decrypted.trim(), ...summary.links.filter((l) => l !== decrypted.trim())];
  }

  if (analysis.format === 'generic') {
    summary.notes.push('الصيغة غير معروفة — الرقم ده استخراج عام (روابط/سيرفرات) من الملف');
  }
  const modernAttempt = (analysis.attempts || []).find((a) => (a.error || '').includes('حديثة'));
  if (modernAttempt) {
    summary.notes.push(modernAttempt.error);
  } else if (!analysis.ok && analysis.attempts && analysis.attempts.length) {
    const first = analysis.attempts[0];
    summary.notes.push(`سبب فشل (${first.format}): ${first.error}`);
  }
  if (result.protections && Object.keys(result.protections).length > 0) {
    summary.notes.push('حماية الملف: ' + JSON.stringify(result.protections).slice(0, 200));
  }
  const autoChain = Array.isArray(result.auto_chain)
    ? result.auto_chain.filter((x: any) => typeof x === 'string' && x)
    : [];
  if (autoChain.length) {
    summary.notes.push('اكتشاف تلقائي — طبقات الفك: ' + autoChain.join(' → ').slice(0, 160));
  }

  const final = finalize(result);
  summary.final = final;
  if (final.configs.length) {
    const best = final.configs[0];
    summary.protocol = String(best.protocol || '').toUpperCase() || null;
    summary.server = best.address || summary.server;
    summary.port = best.port || summary.port;
    if (!summary.name && best.name) summary.name = String(best.name).slice(0, 120);
    if (best.username && !summary.user) summary.user = best.username;
    if (best.password) summary.password = best.password;
    if (best.uuid) summary.uuid = best.uuid;
    if (best.flow) summary.flow = best.flow;
    if (best.encryption) summary.encryption = best.encryption;
    if (best.sni) summary.sni = best.sni;
    if (best.fingerprint) summary.fingerprint = best.fingerprint;
    if (best.alpn) summary.alpn = best.alpn;
    summary.host_header = best.host_header || null;
    summary.path = best.path || null;
    summary.network = best.network || null;
    summary.security = best.security || null;
    summary.links = [
      ...final.links,
      ...summary.links.filter((l) => !final.links.includes(l)),
    ];
    summary.notes = [...final.notes, ...summary.notes];
  }

  return summary;
}

export function toTelegramHtml(
  analysis: AnalysisResult,
  summary: Summary,
  maxPayload = 600
): string {
  const header = analysis.ok ? '✅ <b>تم فك الملف</b>' : '🔎 <b>استخراج عام (فك جزئي)</b>';
  const lines = [header, `📦 النوع: <b>${escapeHtml(summary.app)}</b>`];
  if (summary.protection && summary.protection !== '—') {
    lines.push(`🔐 الحماية: <code>${escapeHtml(summary.protection)}</code>`);
  }
  if (summary.name) {
    lines.push(`🏷️ الاسم: <b>${escapeHtml(summary.name)}</b>`);
  }

  const configs = summary.final?.configs || [];
  if (configs.length) {
    const best = configs[0];
    lines.push('', '📡 <b>الإعداد النهائي — جاهز للاستخدام</b>');
    const proto = String(best.protocol || '').toUpperCase();
    const mode = [best.network, best.security]
      .filter((p) => p && p !== 'none')
      .join('/');
    lines.push(`• النوع: <b>${escapeHtml(proto)}</b>` + (mode ? `  (${escapeHtml(mode)})` : ''));
    lines.push(`• السيرفر: <code>${escapeHtml(best.address)}</code>`);
    lines.push(`• البورت: <code>${escapeHtml(best.port)}</code>`);
    if (best.method) lines.push(`• Method: <code>${escapeHtml(best.method)}</code>`);
    if (best.username) lines.push(`• اليوزر: <code>${escapeHtml(best.username)}</code>`);
    if (best.password) lines.push(`• الباسورد: <code>${escapeHtml(best.password)}</code>`);
    if (best.uuid) lines.push(`• UUID: <code>${escapeHtml(best.uuid)}</code>`);
    if (best.flow) lines.push(`• Flow: <code>${escapeHtml(best.flow)}</code>`);
    if (best.encryption && best.encryption !== 'none') {
      lines.push(`• Encryption: <code>${escapeHtml(best.encryption)}</code>`);
    }
    if (best.alter_id !== undefined && proto === 'VMESS') {
      lines.push(`• AlterId: <code>${escapeHtml(best.alter_id)}</code>`);
    }
    if (best.user_security && proto === 'VMESS') {
      lines.push(`• Security: <code>${escapeHtml(best.user_security)}</code>`);
    }
    if (best.path) lines.push(`• المسار: <code>${escapeHtml(best.path)}</code>`);
    if (best.host_header) lines.push(`• Host: <code>${escapeHtml(best.host_header)}</code>`);
    if (best.sni) lines.push(`• SNI: <code>${escapeHtml(best.sni)}</code>`);
    if (best.public_key) lines.push(`• PublicKey: <code>${escapeHtml(best.public_key)}</code>`);
    if (best.short_id) lines.push(`• ShortId: <code>${escapeHtml(best.short_id)}</code>`);
    if (best.fingerprint) lines.push(`• Fingerprint: <code>${escapeHtml(best.fingerprint)}</code>`);
    if (best.alpn) lines.push(`• ALPN: <code>${escapeHtml(best.alpn)}</code>`);
    if (configs.length > 1) {
      lines.push(`ℹ️ فيه ${configs.length} احتمال للإعداد — كلهن في ملف JSON تحت.`);
    }
  } else if (summary.server || summary.port || summary.uuid) {
    lines.push('', '🌐 <b>السيرفر</b>');
    if (summary.server) lines.push(`• الهوست: <code>${escapeHtml(summary.server)}</code>`);
    if (summary.port) lines.push(`• البورت: <code>${escapeHtml(summary.port)}</code>`);
    if (summary.user) lines.push(`• اليوزر: <code>${escapeHtml(summary.user)}</code>`);
    if (summary.password) lines.push(`• الباسورد: <code>${escapeHtml(summary.password)}</code>`);
    if (summary.uuid) lines.push(`• UUID: <code>${escapeHtml(summary.uuid)}</code>`);
    if (summary.sni) lines.push(`• SNI: <code>${escapeHtml(summary.sni)}</code>`);
    if (summary.proxy && summary.proxy !== summary.server && !summary.proxy.startsWith(`${summary.server}:`)) {
      lines.push(`• Proxy: <code>${escapeHtml(summary.proxy)}</code>`);
    }
  }

  if (summary.payload) {
    let payload = summary.payload;
    if (payload.length > maxPayload) payload = payload.slice(0, maxPayload) + ' …(الملف فيه الباقي)';
    lines.push('', '🧩 <b>البايلود</b>', `<pre>${escapeHtml(payload)}</pre>`);
  }

  if (summary.ssh.length) {
    lines.push('', '🔑 <b>بيانات SSH</b>');
    for (const item of summary.ssh.slice(0, 5)) {
      lines.push(
        `• <code>${escapeHtml(item.user)}:${escapeHtml(item.password)}@${escapeHtml(item.host)}:${escapeHtml(item.port)}</code>`
      );
    }
  }

  if (summary.links.length) {
    lines.push('', '🔗 <b>روابط جاهزة</b>');
    for (const link of summary.links.slice(0, 4)) {
      lines.push(`<code>${escapeHtml(link)}</code>`);
    }
    if (summary.links.length > 4) lines.push('… والباقي في ملف الروابط');
  }

  if (summary.socks.length) {
    lines.push('', '🧦 <b>سيرفرات/بروكسي</b>');
    for (const item of summary.socks.slice(0, 6)) {
      lines.push(`<code>${escapeHtml(item.raw)}</code>`);
    }
  }

  if (summary.notes.length) {
    lines.push('');
    for (const note of summary.notes.slice(0, 3)) {
      lines.push(`ℹ️ ${escapeHtml(note)}`);
    }
  }

  let text = lines.join('\n');
  if (text.length > 3900) text = text.slice(0, 3900) + '\n…(الباقي في ملف JSON)';
  return text;
}

export function toPlain(_analysis: AnalysisResult, summary: Summary): string {
  const out = [`النوع: ${summary.app}`, `الحماية: ${summary.protection}`];
  const pairs: Array<[keyof Summary, string]> = [
    ['name', 'الاسم'],
    ['protocol', 'البروتوكول'],
    ['server', 'الهوست'],
    ['port', 'البورت'],
    ['user', 'اليوزر'],
    ['password', 'الباسورد'],
    ['uuid', 'UUID'],
    ['flow', 'Flow'],
    ['sni', 'SNI'],
    ['host_header', 'Host'],
    ['path', 'المسار'],
    ['proxy', 'Proxy'],
  ];
  for (const [key, label] of pairs) {
    if (summary[key]) out.push(`${label}: ${summary[key]}`);
  }
  if (summary.payload) {
    out.push('البايلود:', summary.payload);
  }
  if (summary.ssh.length) {
    out.push('SSH:');
    for (const item of summary.ssh) {
      out.push(`  ${item.user}:${item.password}@${item.host}:${item.port}`);
    }
  }
  if (summary.links.length) {
    out.push('روابط:');
    for (const link of summary.links) out.push(`  ${link}`);
  }
  if (summary.socks.length) {
    out.push('سيرفرات:');
    for (const item of summary.socks) out.push(`  ${item.raw}`);
  }
  return out.join('\n');
}
