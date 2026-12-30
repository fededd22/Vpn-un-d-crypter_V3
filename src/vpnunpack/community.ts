import { autoUnpack } from './auto.js';

// ---------------------------------------------------------------------------
// Community / extra VPN config formats.
//
// Every one of these apps ships its config in a container whose encryption
// scheme varies by version. Instead of hard-coding a single layout per app,
// each decoder runs the universal auto-detection engine (encoding layers +
// compression + XOR/RC4/AES/XXTEA with an app-name-derived key dictionary)
// and returns the decrypted config under the right format label.
// ---------------------------------------------------------------------------

export class CommunityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CommunityError';
  }
}

export const COMMUNITY_EXTENSIONS: Record<string, string[]> = {
  npvt: ['.npvt', '.npvtsub'],
  hat: ['.hat'],
  sip: ['.sip'],
  tls: ['.tls'],
  wyrhub: ['.wyr', '.int', '.wyhub', '.wyrvpn'],
  renz: ['.7net', '.xhypher', '.tcx', '.renz'],
  sandok: ['.nur', '.tx', '.ultra', '.sandok'],
  noobdev: ['.maya', '.roy', '.ar', '.noobdev'],
  prince: ['.bdnet', '.apnalite', '.hxt', '.prince'],
};

export const COMMUNITY_SCHEMES: Record<string, string[]> = {
  npvt: ['npvt', 'npv', 'npvtsub'],
  hat: ['hat', 'hatunnel'],
  sip: ['sip', 'socksip'],
  tls: ['tls', 'tlstunnel'],
  wyrhub: ['wyr', 'wyrhub', 'wyhub'],
  renz: ['7net', 'xhypher', 'tcx', 'renz'],
  sandok: ['nur', 'tx', 'ultra', 'sandok'],
  noobdev: ['maya', 'roy', 'ar', 'noobdev'],
  prince: ['bdnet', 'apnalite', 'hxt', 'prince'],
};

export function decryptCommunity(format: string, data: Buffer): Record<string, any> {
  const hit = autoUnpack(data);
  if (!hit) {
    throw new CommunityError(
      `تعذّر فك ملف ${format} — الصيغة غير معروفة أو النسخة مشفّرة بمفتاح غير متاح`
    );
  }
  const protection = hit.chain.length ? `auto:${hit.chain.join(' > ')}` : 'auto:plain';
  const config =
    hit.parsed !== null && typeof hit.parsed === 'object'
      ? hit.parsed
      : { decrypted: hit.text || '' };
  return { format, protection, auto_chain: hit.chain, config };
}
