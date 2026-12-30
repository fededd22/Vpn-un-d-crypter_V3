import path from 'node:path';
import * as auto from './auto.js';
import * as community from './community.js';
import * as dark from './dark.js';
import * as ehi from './ehi.js';
import * as ehil from './ehil.js';
import * as generic from './generic.js';
import * as hc from './hc.js';
import * as netmod from './netmod.js';
import * as ssc from './ssc.js';

type Decoder = (data: Buffer) => Record<string, any>;

export const FORMAT_LABELS: Record<string, string> = {
  ehi: 'HTTP Injector (.ehi)',
  ehil: 'HTTP Injector Lock (.ehil)',
  hc: 'HTTP Custom (.hc)',
  ssc: 'SSH Custom (.ssc)',
  netmod: 'NetMod (.nm)',
  dark: 'Dark Tunnel (.dark)',
  npvt: 'NPV Tunnel (.npvt / .npvtsub)',
  hat: 'HA Tunnel (.hat)',
  sip: 'SocksIP (.sip)',
  tls: 'TLS Tunnel (.tls)',
  wyrhub: 'WyrHub VPNs (.wyr / .int)',
  renz: 'Renz VPNs (.7net / .xhypher / .tcx)',
  sandok: 'Sandok VPNs (.nur / .tx / .ultra)',
  noobdev: 'NoobDev VPNs (.maya / .roy / .ar)',
  prince: 'Prince VPNs (.bdnet / .apnalite / .hxt)',
  auto: 'اكتشاف تلقائي (Auto Detect)',
  generic: 'استخراج عام',
};

const communityDecoder = (format: string): Decoder => {
  return (data: Buffer) => community.decryptCommunity(format, data);
};

const DECODERS: Record<string, Decoder> = {
  ehi: ehi.decrypt,
  ehil: ehil.decrypt,
  hc: hc.decrypt,
  ssc: ssc.decrypt,
  netmod: netmod.decrypt,
  dark: dark.decrypt,
  npvt: communityDecoder('npvt'),
  hat: communityDecoder('hat'),
  sip: communityDecoder('sip'),
  tls: communityDecoder('tls'),
  wyrhub: communityDecoder('wyrhub'),
  renz: communityDecoder('renz'),
  sandok: communityDecoder('sandok'),
  noobdev: communityDecoder('noobdev'),
  prince: communityDecoder('prince'),
  auto: auto.autoDecrypt,
};

const EXT_MAP: Record<string, string[]> = {
  '.ehi': ['ehi'],
  '.ehil': ['ehil'],
  '.hc': ['hc'],
  '.ssc': ['ssc'],
  '.nm': ['netmod'],
  '.dark': ['dark'],
  '.npvt': ['npvt'],
  '.npvtsub': ['npvt'],
  '.hat': ['hat'],
  '.sip': ['sip'],
  '.tls': ['tls'],
  '.wyr': ['wyrhub'],
  '.int': ['wyrhub'],
  '.wyhub': ['wyrhub'],
  '.wyrvpn': ['wyrhub'],
  '.7net': ['renz'],
  '.xhypher': ['renz'],
  '.tcx': ['renz'],
  '.renz': ['renz'],
  '.nur': ['sandok'],
  '.tx': ['sandok'],
  '.ultra': ['sandok'],
  '.sandok': ['sandok'],
  '.maya': ['noobdev'],
  '.roy': ['noobdev'],
  '.ar': ['noobdev'],
  '.noobdev': ['noobdev'],
  '.bdnet': ['prince'],
  '.apnalite': ['prince'],
  '.hxt': ['prince'],
  '.prince': ['prince'],
};

const DEFAULT_ORDER = [
  'ehi',
  'ehil',
  'hc',
  'ssc',
  'netmod',
  'dark',
  'npvt',
  'hat',
  'sip',
  'tls',
  'wyrhub',
  'renz',
  'sandok',
  'noobdev',
  'prince',
  'auto',
];

export function detect(data: Buffer, filename = ''): string[] {
  const order: string[] = [];
  const ext = path.extname(filename.toLowerCase());
  if (EXT_MAP[ext]) order.push(...EXT_MAP[ext]);

  const textHead = data.subarray(0, 4096).toString('utf8').trimStart();
  const low = textHead.toLowerCase();
  if (
    low.includes('darktunnel://') ||
    low.includes('"encryptedlockedconfig"') ||
    low.includes('"lockedappconfig"') ||
    (low.startsWith('{') &&
      (low.includes('"injectconfig"') ||
        low.includes('"sshconfig"') ||
        low.includes('"v2rayconfig"')))
  ) {
    order.unshift('dark');
  }
  if (low.startsWith('nm-') || low.includes('nm-vless') || low.includes('nm-trojan')) {
    order.unshift('netmod');
  }
  if (low.startsWith('ssc://')) {
    order.unshift('ssc');
  }
  if (low.startsWith('{') && low.includes('"configdata"') && low.includes('"configsalt"')) {
    order.unshift('ehil');
  }
  for (const [format, schemes] of Object.entries(community.COMMUNITY_SCHEMES)) {
    for (const scheme of schemes) {
      if (low.startsWith(`${scheme}://`)) {
        order.unshift(format);
        break;
      }
    }
  }

  for (const name of DEFAULT_ORDER) {
    if (!order.includes(name)) order.push(name);
  }
  return order;
}

function unwrapVariants(data: Buffer): Buffer[] {
  const variants: Buffer[] = [];
  let frontier: Buffer[] = [data];
  for (let depth = 0; depth < 3; depth++) {
    const nxt: Buffer[] = [];
    for (const blob of frontier) {
      for (const sub of [generic.tryCompress(blob), generic.tryB64(blob), generic.tryHex(blob)]) {
        if (
          sub &&
          !sub.equals(blob) &&
          !variants.some((v) => v.equals(sub)) &&
          sub.length < 8 * 1024 * 1024
        ) {
          variants.push(sub);
          nxt.push(sub);
        }
      }
    }
    frontier = nxt;
    if (!frontier.length) break;
  }
  return variants.slice(0, 8);
}

export interface AnalysisAttempt {
  format: string;
  error: string;
}

export interface AnalysisResult {
  ok: boolean;
  format: string;
  format_label: string;
  result: Record<string, any> | null;
  findings: generic.Findings;
  attempts: AnalysisAttempt[];
  json_text: string | null;
}

export function analyze(data: Buffer, filename = ''): AnalysisResult {
  const attempts: AnalysisAttempt[] = [];
  let result: Record<string, any> | null = null;
  let fmt: string | null = null;

  const sources = [data, ...unwrapVariants(data)];
  for (const source of sources) {
    for (const name of detect(source, filename)) {
      try {
        result = DECODERS[name](source);
        fmt = name;
        break;
      } catch (exc: any) {
        if (exc instanceof hc.HcModernNotSupported) {
          attempts.push({ format: name, error: exc.message });
        } else {
          attempts.push({
            format: name,
            error: `${exc?.name || 'Error'}: ${exc?.message || String(exc)}`,
          });
        }
      }
    }
    if (result !== null) break;
  }

  let parsed: any = null;
  if (result !== null) {
    parsed = result.config;
  } else {
    fmt = 'generic';
    parsed = generic.tryJson(data.toString('utf8'));
  }

  const findings = generic.extract(data, parsed);
  if (result !== null) {
    const serialized = JSON.stringify(result);
    const nestedSource =
      serialized.length <= 2 * 1024 * 1024
        ? Buffer.from(serialized, 'utf8')
        : Buffer.from(JSON.stringify(result.config ?? {}), 'utf8');
    const nested = generic.extract(nestedSource, result.config);
    for (const key of ['links', 'ssh', 'hosts', 'sni', 'payloads'] as const) {
      const merged = [...findings[key]] as any[];
      const seen = new Set(merged.map((x) => JSON.stringify(x)));
      for (const item of nested[key]) {
        const k = JSON.stringify(item);
        if (!seen.has(k)) {
          seen.add(k);
          merged.push(item);
        }
      }
      (findings as any)[key] = merged;
    }
    if (!findings.ssl.length) {
      findings.ssl = nested.ssl;
    }
  }

  const formatName = fmt || 'generic';
  return {
    ok: result !== null,
    format: formatName,
    format_label: FORMAT_LABELS[formatName] || formatName,
    result,
    findings,
    attempts,
    json_text: result ? JSON.stringify(result, null, 2) : null,
  };
}
