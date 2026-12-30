import { isValidHex, sha256, toUtf8Strict } from './cryptoUtils.js';

export const PLACEHOLDER_HOSTS = new Set([
  'google.com',
  'www.google.com',
  'youtube.com',
  'bing.com',
  'example.com',
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '1.1.1.1',
  '8.8.8.8',
  'cloudflare.com',
  'speedtest.net',
  'microsoft.com',
]);

const VAR_RE_QUOTED = /"\$([A-Z0-9_]+)"/g;
const VAR_RE_BARE = /\$([A-Z0-9_]+)/g;

export function decodeHexField(value: string): string | null {
  if (typeof value !== 'string' || !value.toLowerCase().startsWith('hex:')) return null;
  const rawHex = value.slice(4).trim();
  if (!isValidHex(rawHex)) return null;
  const blob = Buffer.from(rawHex, 'hex');
  const emptyHash = sha256(Buffer.alloc(0)).toString('hex');
  if (
    blob.length === 96 &&
    blob.subarray(0, 64).toString('ascii') === emptyHash &&
    blob.subarray(64).toString('hex') === emptyHash
  ) {
    return '';
  }
  try {
    const text = toUtf8Strict(blob);
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (!(c > 31 || c === 10 || c === 13 || c === 9)) return null;
    }
    return text.trim();
  } catch {
    return null;
  }
}

function varValue(name: string): any {
  const upper = name.toUpperCase();
  if (upper.endsWith('ENABLED') || upper.endsWith('ENABLE')) return true;
  if (upper.endsWith('PORT')) return 10808;
  if (upper.endsWith('HOST')) return '127.0.0.1';
  if (upper.endsWith('PATH')) return '/';
  return '';
}

function loadsLenient(text: string): any {
  let clean = text.trim();
  try {
    return JSON.parse(clean);
  } catch {
    // substitute $VARS
  }
  clean = clean.replace(VAR_RE_QUOTED, (_, name) => JSON.stringify(varValue(name)));
  clean = clean.replace(VAR_RE_BARE, (_, name) => JSON.stringify(varValue(name)));
  return JSON.parse(clean);
}

function* iterNodes(obj: any): Generator<any> {
  yield obj;
  if (typeof obj === 'string') {
    return;
  } else if (Array.isArray(obj)) {
    for (const v of obj) yield* iterNodes(v);
  } else if (obj && typeof obj === 'object') {
    for (const v of Object.values(obj)) yield* iterNodes(v);
  }
}

function realOutbound(config: Record<string, any>): Record<string, any> | null {
  let fallback: Record<string, any> | null = null;
  for (const out of config.outbounds || []) {
    if (!out || typeof out !== 'object') continue;
    const protocol = String(out.protocol || '').toLowerCase();
    if (['socks', 'http', 'freedom', 'blackhole', 'dns'].includes(protocol)) continue;
    if (!fallback) fallback = out;
    const parsed = parseOutbound(out);
    if (parsed.uuid || parsed.password) return out;
  }
  return fallback;
}

function scoreV2rayConfig(parsed: Record<string, any>): number {
  const out = realOutbound(parsed);
  if (!out) return 0;
  const conf = parseOutbound(out);
  let score = 1;
  if (conf.address && !PLACEHOLDER_HOSTS.has(String(conf.address).toLowerCase())) score += 2;
  if (conf.uuid || conf.password) score += 4;
  return score;
}

function findV2rayConfig(obj: any): Record<string, any> | null {
  let best: [number, Record<string, any>] | null = null;
  for (const node of iterNodes(obj)) {
    if (node && typeof node === 'object' && !Array.isArray(node) && Array.isArray(node.outbounds) && node.outbounds.length) {
      const score = scoreV2rayConfig(node);
      if (best === null || score > best[0]) {
        best = [score, node];
      }
      continue;
    }
    if (typeof node === 'string') {
      const stripped = node.trim();
      if (!stripped.startsWith('{') || !stripped.includes('outbounds')) continue;
      try {
        const parsed = loadsLenient(stripped);
        if (parsed && typeof parsed === 'object' && Array.isArray(parsed.outbounds) && parsed.outbounds.length) {
          const score = scoreV2rayConfig(parsed);
          if (best === null || score > best[0]) {
            best = [score, parsed];
          }
        }
      } catch {
        continue;
      }
    }
  }
  return best ? best[1] : null;
}

function deepGet(data: any, ...keys: string[]): any {
  let cur = data;
  for (const k of keys) {
    if (cur && typeof cur === 'object') cur = cur[k];
    else return undefined;
  }
  return cur;
}

function parseOutbound(out: Record<string, any>): Record<string, any> {
  const protocol = String(out.protocol || '').toLowerCase();
  const settings = out.settings || {};
  const stream = out.streamSettings || {};

  let server: Record<string, any> = {};
  if (Array.isArray(settings.servers) && settings.servers.length) {
    server = settings.servers[0] || {};
  } else if (Array.isArray(settings.vnext) && settings.vnext.length) {
    server = settings.vnext[0] || {};
  } else if (typeof settings.server === 'string' || typeof settings.address === 'string') {
    server = settings;
  }

  const users = Array.isArray(server.users)
    ? server.users
    : Array.isArray(settings.users)
    ? settings.users
    : [];
  const user = (users[0] && typeof users[0] === 'object' ? users[0] : {}) as Record<string, any>;

  const network = String(stream.network || 'tcp').toLowerCase();
  const security = String(stream.security || 'none').toLowerCase();
  const tls = stream.tlsSettings || {};
  const reality = stream.realitySettings || {};
  const ws = stream.wsSettings || {};
  const httpupgrade = stream.httpupgradeSettings || {};
  const xhttp = stream.xhttpSettings || stream.splithttpSettings || {};
  const grpc = stream.grpcSettings || {};
  const http = stream.httpSettings || {};
  const tcpHeaderReq = deepGet(stream, 'tcpSettings', 'header', 'request') || {};

  const headers: Record<string, any> = {};
  for (const [k, v] of Object.entries(ws.headers || tcpHeaderReq.headers || {})) {
    headers[k.toLowerCase()] = v;
  }
  const rawHostHeader =
    headers.host ??
    httpupgrade.host ??
    xhttp.host ??
    (Array.isArray(http.host) ? http.host[0] : http.host) ??
    '';
  const hostHeader = Array.isArray(rawHostHeader)
    ? String(rawHostHeader[0] || '')
    : String(rawHostHeader || '');

  const rawPath =
    ws.path ??
    httpupgrade.path ??
    xhttp.path ??
    grpc.serviceName ??
    http.path ??
    (Array.isArray(tcpHeaderReq.path) ? tcpHeaderReq.path[0] : tcpHeaderReq.path) ??
    '';
  const pathVal = Array.isArray(rawPath) ? String(rawPath[0] || '') : String(rawPath || '');

  const address = String(server.address || server.host || server.server || '');
  const parsedPort = parseInt(String(server.port ?? 443), 10);
  const port = Number.isFinite(parsedPort) ? parsedPort : 443;

  const sni = String(tls.serverName || reality.serverName || '');
  const fingerprint = String(tls.fingerprint || reality.fingerprint || '');
  const alpn = Array.isArray(tls.alpn)
    ? tls.alpn.filter(Boolean).join(',')
    : typeof tls.alpn === 'string'
    ? tls.alpn
    : '';

  const conf: Record<string, any> = {
    protocol,
    address,
    port,
    network,
    security,
    sni,
    allow_insecure: Boolean(tls.allowInsecure),
    path: pathVal,
    host_header: hostHeader,
  };

  if (fingerprint) conf.fingerprint = fingerprint;
  if (alpn) conf.alpn = alpn;
  if (security === 'reality') {
    if (reality.publicKey) conf.public_key = String(reality.publicKey);
    if (reality.shortId) conf.short_id = String(reality.shortId);
    if (reality.spiderX) conf.spider_x = String(reality.spiderX);
  }
  if (network === 'xhttp' || network === 'splithttp') {
    if (xhttp.mode) conf.mode = String(xhttp.mode);
  }
  if (network === 'grpc' && grpc.multiMode) {
    conf.mode = 'multi';
  }

  if (protocol === 'trojan') {
    conf.password = String(server.password || user.password || settings.password || '');
  } else if (protocol === 'vless' || protocol === 'vmess') {
    conf.uuid = String(
      user.id || user.uuid || server.id || server.uuid || settings.id || settings.uuid || ''
    );
    conf.flow = String(user.flow || server.flow || '');
    if (protocol === 'vless') {
      conf.encryption = String(user.encryption || server.encryption || 'none');
    } else {
      const aid = Number(user.alterId ?? server.alterId ?? 0);
      conf.alter_id = Number.isFinite(aid) ? aid : 0;
      conf.user_security = String(user.security || server.security || 'auto');
    }
  } else if (protocol === 'shadowsocks') {
    conf.password = String(server.password || user.password || settings.password || '');
    conf.method = String(server.method || settings.method || '');
  }

  conf.mux = Boolean(deepGet(out, 'mux', 'enabled'));
  return conf;
}

function buildLinks(conf: Record<string, any>, label = ''): string[] {
  const proto = conf.protocol;
  const net = conf.network || 'tcp';
  const sec = conf.security || 'none';
  const params: string[] = [];
  if (net && net !== 'tcp') params.push(`type=${encodeURIComponent(net)}`);
  if (sec && sec !== 'none') params.push(`security=${encodeURIComponent(sec)}`);
  if (conf.sni) params.push(`sni=${encodeURIComponent(String(conf.sni))}`);
  if (conf.fingerprint) params.push(`fp=${encodeURIComponent(String(conf.fingerprint))}`);
  if (conf.alpn) params.push(`alpn=${encodeURIComponent(String(conf.alpn))}`);
  if (conf.host_header) params.push(`host=${encodeURIComponent(String(conf.host_header))}`);
  if (conf.path) {
    if (net === 'grpc') {
      params.push(`serviceName=${encodeURIComponent(String(conf.path))}`);
    } else {
      params.push(`path=${encodeURIComponent(String(conf.path))}`);
    }
  }
  if (conf.mode) params.push(`mode=${encodeURIComponent(String(conf.mode))}`);
  if (conf.public_key) params.push(`pbk=${encodeURIComponent(String(conf.public_key))}`);
  if (conf.short_id) params.push(`sid=${encodeURIComponent(String(conf.short_id))}`);
  if (conf.spider_x) params.push(`spx=${encodeURIComponent(String(conf.spider_x))}`);
  if (conf.allow_insecure) params.push('allowInsecure=1');
  const alias = encodeURIComponent(String(label || conf.name || 'config'));
  const host = conf.address || '';
  const port = conf.port;

  if (proto === 'trojan') {
    const query = params.join('&');
    return [
      `trojan://${encodeURIComponent(String(conf.password || ''))}@${host}:${port}${
        query ? `?${query}` : ''
      }#${alias}`,
    ];
  }
  if (proto === 'vless') {
    params.unshift(`encryption=${encodeURIComponent(String(conf.encryption || 'none'))}`);
    if (conf.flow) params.push(`flow=${encodeURIComponent(String(conf.flow))}`);
    const query = params.join('&');
    return [`vless://${conf.uuid || ''}@${host}:${port}${query ? `?${query}` : ''}#${alias}`];
  }
  if (proto === 'vmess') {
    const payload = {
      v: '2',
      ps: label || 'config',
      add: host,
      port: String(port),
      id: conf.uuid || '',
      aid: String(conf.alter_id ?? 0),
      scy: conf.user_security || 'auto',
      net,
      type: 'none',
      host: conf.host_header || '',
      path: conf.path || '',
      tls: sec === 'none' ? '' : sec,
      sni: conf.sni || '',
      ...(conf.fingerprint ? { fp: conf.fingerprint } : {}),
      ...(conf.alpn ? { alpn: conf.alpn } : {}),
    };
    const blob = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
    return [`vmess://${blob}`];
  }
  if (proto === 'shadowsocks' && conf.method) {
    const userinfo = Buffer.from(`${conf.method}:${conf.password || ''}`, 'utf8').toString('base64url');
    return [`ss://${userinfo}@${host}:${port}#${alias}`];
  }
  return [];
}

function cleanXrayConfig(conf: Record<string, any>): Record<string, any> {
  const outbound: Record<string, any> = {
    tag: 'proxy',
    protocol: conf.protocol,
    settings: {},
    streamSettings: {},
  };
  const proto = conf.protocol;
  if (proto === 'trojan') {
    outbound.settings = {
      servers: [
        {
          address: conf.address,
          port: conf.port,
          password: conf.password || '',
        },
      ],
    };
  } else if (proto === 'vless') {
    const userObj: Record<string, any> = {
      id: conf.uuid || '',
      encryption: conf.encryption || 'none',
    };
    if (conf.flow) userObj.flow = conf.flow;
    outbound.settings = {
      vnext: [
        {
          address: conf.address,
          port: conf.port,
          users: [userObj],
        },
      ],
    };
  } else if (proto === 'vmess') {
    outbound.settings = {
      vnext: [
        {
          address: conf.address,
          port: conf.port,
          users: [
            {
              id: conf.uuid || '',
              alterId: Number(conf.alter_id ?? 0) || 0,
              security: conf.user_security || 'auto',
            },
          ],
        },
      ],
    };
  } else if (proto === 'shadowsocks') {
    outbound.settings = {
      servers: [
        {
          address: conf.address,
          port: conf.port,
          method: conf.method || 'aes-256-gcm',
          password: conf.password || '',
        },
      ],
    };
  }

  const stream: Record<string, any> = { network: conf.network || 'tcp' };
  if (conf.security === 'tls' || conf.security === 'xtls') {
    stream.security = 'tls';
    stream.tlsSettings = {
      serverName: conf.sni || conf.host_header || conf.address,
      allowInsecure: Boolean(conf.allow_insecure),
      ...(conf.fingerprint ? { fingerprint: conf.fingerprint } : {}),
      ...(conf.alpn ? { alpn: String(conf.alpn).split(',').filter(Boolean) } : {}),
    };
  } else if (conf.security === 'reality') {
    stream.security = 'reality';
    stream.realitySettings = {
      serverName: conf.sni || conf.host_header || conf.address,
      ...(conf.fingerprint ? { fingerprint: conf.fingerprint } : {}),
      ...(conf.public_key ? { publicKey: conf.public_key } : {}),
      ...(conf.short_id ? { shortId: conf.short_id } : {}),
      ...(conf.spider_x ? { spiderX: conf.spider_x } : {}),
    };
  }
  if (conf.network === 'ws') {
    stream.wsSettings = {
      path: conf.path || '/',
      headers: { Host: conf.host_header || conf.address },
    };
  } else if (conf.network === 'httpupgrade') {
    stream.httpupgradeSettings = {
      path: conf.path || '/',
      host: conf.host_header || conf.address,
    };
  } else if (conf.network === 'xhttp' || conf.network === 'splithttp') {
    stream[conf.network === 'xhttp' ? 'xhttpSettings' : 'splithttpSettings'] = {
      path: conf.path || '/',
      host: conf.host_header || conf.address,
      ...(conf.mode ? { mode: conf.mode } : {}),
    };
  } else if (conf.network === 'grpc') {
    stream.grpcSettings = {
      serviceName: conf.path || '',
      ...(conf.mode === 'multi' ? { multiMode: true } : {}),
    };
  }
  outbound.streamSettings = stream;
  if (conf.mux) outbound.mux = { enabled: true, concurrency: 8 };

  return {
    log: { loglevel: 'warning' },
    inbounds: [
      {
        tag: 'socks',
        listen: '127.0.0.1',
        port: 10808,
        protocol: 'socks',
        settings: { auth: 'noauth', udp: true },
        sniffing: { enabled: true, destOverride: ['http', 'tls'] },
      },
      {
        tag: 'http',
        listen: '127.0.0.1',
        port: 10809,
        protocol: 'http',
        sniffing: { enabled: true, destOverride: ['http', 'tls'] },
      },
    ],
    outbounds: [outbound, { tag: 'direct', protocol: 'freedom' }],
    routing: {
      domainStrategy: 'AsIs',
      rules: [{ type: 'field', outboundTag: 'direct', domain: ['geosite:private'] }],
    },
  };
}

export interface FinalResult {
  configs: Array<Record<string, any>>;
  links: string[];
  notes: string[];
  xray: Record<string, any> | null;
}

function stripHtmlNote(raw: string): string {
  return String(raw)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(h[1-6]|p|div|li)>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .split(/\r?\n/)
    .map((l) => l.replace(/\s+/g, ' ').trim())
    .filter(Boolean)
    .join('\n');
}

function cleanOptValue(val: any): string {
  const s = String(val ?? '').trim();
  return !s || s.toLowerCase() === 'none' ? '' : s;
}

function normalizeNetmodProtocol(raw: any): string {
  const p = String(raw || '').trim().toLowerCase();
  if (p === 'ss') return 'shadowsocks';
  return p;
}

function extractNetmodConfigs(result: any): { configs: Array<Record<string, any>>; notes: string[] } {
  const configs: Array<Record<string, any>> = [];
  const notes: string[] = [];
  const seenNote = new Set<string>();
  const cfg = result?.config;
  const items = Array.isArray(cfg?.Common)
    ? cfg.Common
    : Array.isArray(cfg?.Profiles)
    ? cfg.Profiles
    : [];

  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const protocol = normalizeNetmodProtocol(item.Protocol || item.protocol);
    const address = String(item.Hostname || item.Host || item.Server || item.Address || '').trim();
    if (!protocol || !address) continue;
    const portNum = parseInt(String(item.Port ?? item.port ?? 443), 10);
    const port = Number.isFinite(portNum) ? portNum : 443;
    const network = cleanOptValue(item.TransferProtocol || item.Network).toLowerCase() || 'tcp';
    const security = cleanOptValue(item.TLSType || item.Security).toLowerCase() || 'none';
    const hostHeader = cleanOptValue(item.Host) && cleanOptValue(item.Host) !== address
      ? cleanOptValue(item.Host)
      : cleanOptValue(item.HostHeader);
    const sni = cleanOptValue(item.SNI || item.Sni);
    const pathVal = cleanOptValue(item.Path || item.ServiceName);
    const fingerprint = cleanOptValue(item.FingerPrint || item.Fingerprint);
    const alpn = cleanOptValue(item.Alpn);
    const name = String(item.Remark || item.Name || '').trim();

    const conf: Record<string, any> = {
      protocol,
      address,
      port,
      network,
      security,
      sni,
      allow_insecure: Boolean(item.AllowInsecure || item.Insecure),
      path: pathVal,
      host_header: hostHeader,
      mux: Boolean(item.Mux),
    };
    if (name) conf.name = name;
    if (fingerprint) conf.fingerprint = fingerprint;
    if (alpn) conf.alpn = alpn;
    if (item.PublicKey) conf.public_key = String(item.PublicKey);
    if (item.ShortId || item.ShortID) conf.short_id = String(item.ShortId || item.ShortID);
    if (item.SpiderX) conf.spider_x = String(item.SpiderX);

    if (protocol === 'trojan') {
      conf.password = String(item.Password || '');
    } else if (protocol === 'vless' || protocol === 'vmess') {
      conf.uuid = String(item.UUID || item.Uuid || item.Id || item.ID || item.Password || '');
      conf.flow = cleanOptValue(item.Flow);
      if (protocol === 'vless') {
        conf.encryption = String(item.Encryption || 'none');
      } else {
        const aid = Number(item.AlterID ?? item.AlterId ?? 0);
        conf.alter_id = Number.isFinite(aid) ? aid : 0;
        conf.user_security = String(item.Cipher || item.Method || 'auto');
      }
    } else if (protocol === 'shadowsocks') {
      conf.password = String(item.Password || '');
      conf.method = String(item.Method || item.Cipher || 'aes-256-gcm');
    } else if (protocol === 'ssh') {
      conf.username = String(item.Username || item.User || '');
      conf.password = String(item.Password || '');
    }

    configs.push(conf);

    // Extract readable note from Opts (parsed object or JSON string)
    let optsObj: any = item.Opts;
    if (typeof optsObj === 'string') {
      try {
        optsObj = JSON.parse(optsObj);
      } catch {
        optsObj = null;
      }
    }
    if (optsObj && typeof optsObj.note === 'string' && optsObj.note.trim()) {
      const cleanNote = stripHtmlNote(optsObj.note);
      if (cleanNote && !seenNote.has(cleanNote)) {
        seenNote.add(cleanNote);
        notes.push(cleanNote);
      }
    }
  }
  return { configs, notes };
}

export function finalize(result: any): FinalResult {
  const out: FinalResult = { configs: [], links: [], notes: [], xray: null };
  if (!result || typeof result !== 'object') return out;

  const v2ray = findV2rayConfig(result);
  if (!v2ray) {
    // Handle NetMod structured Common[] / Profiles[] configs
    const nm = extractNetmodConfigs(result);
    if (!nm.configs.length) return out;
    out.configs = nm.configs;
    out.notes = nm.notes;
    for (const item of nm.configs) {
      out.links.push(...buildLinks(item, item.name || deepGet(result, 'config', 'name') || 'config'));
    }
    const xrayTarget = nm.configs.find((c) => ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(c.protocol));
    if (xrayTarget) {
      out.xray = cleanXrayConfig(xrayTarget);
    }
    return out;
  }
  const raw = realOutbound(v2ray);
  if (!raw) return out;

  const conf = parseOutbound(raw);
  out.configs.push(conf);

  const hostHeader = conf.host_header || '';
  if (
    hostHeader &&
    hostHeader.toLowerCase() !== String(conf.address).toLowerCase() &&
    PLACEHOLDER_HOSTS.has(String(conf.address).toLowerCase())
  ) {
    out.notes.push(
      `العنوان المكتوب ${conf.address} تمويه؛ الـ Host الحقيقي هو ${hostHeader} — الرابط تحت بيستخدم السيرفر الحقيقي، ونسخة تانية بالعنوان الأصلي في ملف JSON.`
    );
    const alt = { ...conf, address: hostHeader, note: 'address = ws Host (المحتمل الأصح)' };
    out.configs.unshift(alt);
    conf.note = 'address كما هو في الملف الأصلي';
  }

  const name = String(deepGet(result, 'config', 'name') || 'config');
  for (const item of out.configs) {
    out.links.push(...buildLinks(item, name));
  }
  out.xray = cleanXrayConfig(out.configs[0]);

  const locked = deepGet(result, 'decryptedLockedConfig', 'DecryptedInnerConfig', 'SshConfig');
  if (locked && typeof locked === 'object' && locked.IsLocked && !locked.Host && !locked.host) {
    const protoUpper = String(conf.protocol || 'V2RAY').toUpperCase();
    if (String(conf.protocol) !== 'ssh') {
      out.notes.push(`طبقة SSH مقفولة وفاضية — مش محتاجة أصلاً، النفق شغّال بـ ${protoUpper}.`);
    }
  }

  const appPwd = deepGet(result, 'decryptedLockedConfig', 'LockedAppConfig', 'Password');
  if (typeof appPwd === 'string' && appPwd.toLowerCase().startsWith('hex:')) {
    if (decodeHexField(appPwd) === '') {
      out.notes.push('حقل Password في إعداد التطبيق فاضي/مقفول (مش باسورد النفق).');
    }
  }

  return out;
}
