import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
  analyze,
  buildSummary,
  cryptoUtils,
  dark,
  ehi,
  hc,
  ssc,
  toTelegramHtml,
} from './vpnunpack/index.js';

const {
  aesCbcEncrypt,
  aesCfbEncrypt,
  aesEcbEncrypt,
  chacha20LegacyXor,
  poly1305Mac,
  randomBytes,
  xxteaEncrypt,
} = cryptoUtils;

// ------------------------------------------------------------------- EHI
export function buildEhi(config: Record<string, any>): Buffer {
  const innerIv = randomBytes(16);
  const plaintext = Buffer.from(JSON.stringify(config), 'utf8');
  const padLen = (4 - (plaintext.length % 4)) % 4;
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32LE(plaintext.length, 0);
  const body = Buffer.concat([plaintext, Buffer.alloc(padLen), lenBuf]);
  const xx = xxteaEncrypt(body, ehi.XXTEA_KEY);
  const innerCt = aesCbcEncrypt(xx, ehi.L2_KEY, innerIv);
  const layer1 = Buffer.from(
    `${innerIv.toString('base64')}:x:${innerCt.toString('base64')}`,
    'utf8'
  );
  const payload = aesCbcEncrypt(layer1, ehi.L1_KEY, Buffer.from(ehi.OUTER_IVS[0][1], 'hex'));
  const len1 = Buffer.alloc(2);
  len1.writeUInt16BE(4, 0);
  const len2 = Buffer.alloc(2);
  len2.writeUInt16BE(3, 0);
  const pLen = Buffer.alloc(4);
  pLen.writeUInt32BE(payload.length, 0);
  const header = Buffer.concat([
    len1,
    Buffer.from('meta', 'ascii'),
    Buffer.alloc(8),
    len2,
    Buffer.from('cfg', 'ascii'),
    pLen,
    Buffer.alloc(8),
  ]);
  return Buffer.concat([header, payload]);
}

// -------------------------------------------------------------------- HC
function hcHex(text: string, key: Buffer, nonce: Buffer): string {
  const ct = chacha20LegacyXor(Buffer.from(text, 'utf8'), key, nonce, 1n);
  return Buffer.concat([ct, randomBytes(16)]).toString('hex');
}

export function buildHc(slots: string[], password = 'https://t.me/test'): Buffer {
  const delimiter = '|';
  const stream = hcHex(slots.join(delimiter), hc.KEY_SLOTS, hc.STATIC_NONCE);
  const outer = {
    a: { xy: stream, uv: delimiter },
    e: hcHex(password, hc.KEY_FIELDS, hc.STATIC_NONCE),
  };
  const payload = Buffer.from(JSON.stringify(outer), 'utf8');
  const ct = chacha20LegacyXor(payload, hc.KEY_FILE, hc.STATIC_NONCE, 1n);
  const hexText = Buffer.concat([ct, randomBytes(16)]).toString('hex');
  const mapped = Buffer.allocUnsafe(hexText.length);
  for (let i = 0; i < hexText.length; i++) {
    mapped[i] = hexText.charCodeAt(i) ^ hc.OUTER_XOR_KEY[i % hc.OUTER_XOR_KEY.length];
  }
  return mapped;
}

// ----------------------------------------------------------------- NetMod
export function buildNetmod(obj: Record<string, any>): Buffer {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  const ct = aesEcbEncrypt(body, Buffer.from('_netsyna_netmod_', 'ascii'));
  return Buffer.from(`nm-vless://${ct.toString('base64')}`, 'utf8');
}

// -------------------------------------------------------------------- SSC
function sscAead(plaintext: Buffer, key: Buffer, nonce: Buffer): Buffer {
  const ct = chacha20LegacyXor(plaintext, key, nonce, 1n);
  const polyKey = chacha20LegacyXor(Buffer.alloc(32), key, nonce, 0n);
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(ct.length), 0);
  const tag = poly1305Mac(polyKey, Buffer.concat([Buffer.alloc(8), ct, lenBuf]));
  return Buffer.concat([ct, tag]);
}

export function buildSsc(profileFields: Record<string, string>, userKey: string): Buffer {
  const nonceHex = [...userKey.slice(16, 32)].reverse().join('') + '68' + userKey.slice(0, 16);
  const nonce = Buffer.from(nonceHex, 'hex').subarray(0, 8);
  const profile: Record<string, any> = {
    b: userKey,
    e: 'test-config',
    m: '443',
    z: '22',
  };
  for (const [field, value] of Object.entries(profileFields)) {
    const ct = chacha20LegacyXor(
      Buffer.concat([Buffer.from(value, 'utf8'), Buffer.alloc(8)]),
      ssc.L3_KEY,
      nonce,
      1n
    );
    profile[field] = ct.toString('hex');
  }
  const outer = { a: [profile] };
  return Buffer.from(
    sscAead(Buffer.from(JSON.stringify(outer), 'utf8'), ssc.L1_KEY, ssc.FIXED_NONCE).toString('hex'),
    'utf8'
  );
}

// ------------------------------------------------------------------- Dark
function mpPack(value: any): Buffer {
  if (value === null || value === undefined) return Buffer.from([0xc0]);
  if (value === true) return Buffer.from([0xc3]);
  if (value === false) return Buffer.from([0xc2]);
  if (typeof value === 'number') {
    if (value >= 0 && value < 128) return Buffer.from([value]);
    if (value >= 0 && value < 256) return Buffer.from([0xcc, value]);
    const b = Buffer.alloc(3);
    b[0] = 0xcd;
    b.writeUInt16BE(value, 1);
    return b;
  }
  if (typeof value === 'string') {
    const raw = Buffer.from(value, 'utf8');
    if (raw.length < 32) return Buffer.concat([Buffer.from([0xa0 | raw.length]), raw]);
    if (raw.length < 256) return Buffer.concat([Buffer.from([0xd9, raw.length]), raw]);
    const h = Buffer.alloc(3);
    h[0] = 0xda;
    h.writeUInt16BE(raw.length, 1);
    return Buffer.concat([h, raw]);
  }
  if (Buffer.isBuffer(value)) {
    if (value.length < 256) return Buffer.concat([Buffer.from([0xc4, value.length]), value]);
    const h = Buffer.alloc(3);
    h[0] = 0xc5;
    h.writeUInt16BE(value.length, 1);
    return Buffer.concat([h, value]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([Buffer.from([0x90 | value.length]), ...value.map(mpPack)]);
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value);
    const parts: Uint8Array[] = [Buffer.from([0x80 | entries.length])];
    for (const [k, v] of entries) {
      parts.push(mpPack(k), mpPack(v));
    }
    return Buffer.concat(parts);
  }
  throw new TypeError(typeof value);
}

export function buildDark(): Buffer {
  const inner = {
    SshConfig: { host: '1.2.3.4', port: 22 },
    EncryptedSshConfig: aesCfbEncrypt(
      Buffer.from(JSON.stringify({ host: '5.6.7.8', username: 'root', password: 'secret' }), 'utf8'),
      dark.INNER_KEY,
      dark.IV
    ),
    EncryptedSni: aesCfbEncrypt(Buffer.from('cdn.example.com', 'utf8'), dark.INNER_KEY, dark.IV),
  };
  const outer = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(inner), dark.INNER_KEY, dark.IV),
  };
  const payload = aesCfbEncrypt(mpPack(outer), dark.OUTER_KEY, dark.IV);
  return Buffer.from(
    JSON.stringify({ encryptedLockedConfig: payload.toString('base64') }),
    'utf8'
  );
}

export interface TestCheck {
  label: string;
  ok: boolean;
  detail?: string;
}

export function runSelfTests(): { ok: boolean; checks: TestCheck[] } {
  const checks: TestCheck[] = [];
  const check = (label: string, condition: boolean, detail = ''): void => {
    checks.push({ label, ok: condition, detail: condition ? undefined : detail });
  };

  // --- EHI
  const ehiCfg = {
    configName: 'MyProfile',
    configHost: 'server.example.com',
    configPort: 443,
    configUsername: 'root',
    configPassword: 'p@ss',
    configMessage: '',
    configPayload: 'CONNECT server.example.com:443 HTTP/1.1[crlf]Host: x[crlf][crlf]',
  };
  let res = analyze(buildEhi(ehiCfg), 'sample.ehi');
  check('EHI: يُكتشف ويُفكّ', res.ok && res.format === 'ehi', JSON.stringify(res.attempts));
  if (res.ok && res.result) {
    const cfg = res.result.config;
    check('EHI: الهوست صح', cfg.configHost === 'server.example.com', String(cfg.configHost));
    check('EHI: اليوزر صح', cfg.configUsername === 'root', String(cfg.configUsername));
  }
  let summary = buildSummary(res);
  check('EHI: الملخّص يطلّع السيرفر', summary.server === 'server.example.com', JSON.stringify(summary));
  check('EHI: الملخّص يطلّع اليوزر', summary.user === 'root', String(summary.user));

  // --- HC
  const slots = new Array(hc.SLOT_COUNT).fill('x');
  slots[0] = 'CONNECT host.example.com:443 HTTP/1.1[crlf]Host: host.example.com[crlf][crlf]';
  slots[7] = 'root:22@9.9.9.9:mypass';
  slots[12] = 'sni.example.com';
  slots[18] = 'Config-Name';
  res = analyze(buildHc(slots), 'sample.hc');
  check('HC: يُكتشف ويُفكّ', res.ok && res.format === 'hc', JSON.stringify(res.attempts));
  if (res.ok && res.result) {
    const cfg = res.result.config;
    check(
      'HC: البايلود صح',
      String(cfg.payload || '').includes('CONNECT host.example.com'),
      String(cfg.payload)
    );
    check('HC: SNI صح', cfg.sni === 'sni.example.com', String(cfg.sni));
    check('HC: اسم الإعداد', cfg.name === 'Config-Name', String(cfg.name));
    check('HC: بيانات SSH', String(cfg.sshField || '').includes('9.9.9.9'), String(cfg.sshField));
  }
  summary = buildSummary(res);
  check('HC: الملخّص يطلّع SNI', summary.sni === 'sni.example.com', String(summary.sni));

  // --- HC empty encrypted slot (16-byte tag) + Braille negative numeric pairs + port range
  {
    const JKL_KEY_OLD = Buffer.from([
      0xd5, 0xd4, 0xd3, 0xd2, 0xd1, 0xd0, 0xcf, 0xce, 0xcd, 0xcc, 0xbd, 0xbc,
      0xbb, 0xba, 0xb9, 0xb8, 0xb7, 0xb6, 0xb5, 0xb4,
    ]);
    const BRAILLE_ALPHA = Array.from(
      '⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵⠼⠁⠼⠃⠼⠉⠼⠙⠼⠑⠼⠋⠼⠛⠼⠓⠼⠊⠼⠚'
    );
    const encBraille = (plain: string) => {
      let out = '';
      for (const byte of Buffer.from(plain, 'utf8')) {
        out += BRAILLE_ALPHA[(byte >> 4) & 0x0f] + BRAILLE_ALPHA[byte & 0x0f];
      }
      return out;
    };
    const encNested = (plain: string) => {
      const b1 = Buffer.from(Buffer.from(plain, 'utf8').toString('base64'), 'utf8');
      for (let i = 0; i < b1.length; i++) b1[i] ^= JKL_KEY_OLD[i % JKL_KEY_OLD.length];
      return b1.toString('base64');
    };
    const hcRegSlots = new Array(hc.SLOT_COUNT).fill('');
    const emptyTag = hcHex('', hc.KEY_FIELDS, hc.STATIC_NONCE);
    hcRegSlots[0] = emptyTag;
    hcRegSlots[2] = 'true';
    hcRegSlots[4] = 'lifeTime';
    hcRegSlots[7] = hcHex(
      encNested(
        encBraille(
          'ali.lawsonjamesblog.com.ng:1-65535@1540710799.12.849238655.18.1259068333.23.-338479006.23:1540698511.12.848075391.18.1234951085.23.-375179166.23'
        )
      ),
      hc.KEY_FIELDS,
      hc.STATIC_NONCE
    );
    hcRegSlots[12] = emptyTag;
    hcRegSlots[27] = '645';
    const regRes = analyze(buildHc(hcRegSlots, ''), 'reg-645.hc');
    const regSummary = buildSummary(regRes);
    check('HC: الخانة الفاضية ترجع فارغة مش hex', regRes.result?.config?.payload === '', String(regRes.result?.config?.payload));
    check(
      'HC: فك يوزر وباسورد الأرقام السالبة',
      regRes.result?.config?.sshField === 'ali.lawsonjamesblog.com.ng:1-65535@ayaz:1234',
      String(regRes.result?.config?.sshField)
    );
    check(
      'HC: الملخّص يطلّع السيرفر والبورت واليوزر والباسورد',
      regSummary.server === 'ali.lawsonjamesblog.com.ng' &&
        regSummary.port === '1-65535' &&
        regSummary.user === 'ayaz' &&
        regSummary.password === '1234',
      JSON.stringify({
        server: regSummary.server,
        port: regSummary.port,
        user: regSummary.user,
        password: regSummary.password,
      })
    );
  }

  // --- NetMod
  res = analyze(buildNetmod({ host: 'nm.example.com', port: 443, uuid: 'abc-123' }), 'sample.nm');
  check('NetMod: يُفكّ', res.ok && res.format === 'netmod', JSON.stringify(res.attempts));
  if (res.ok && res.result) {
    const text = String(res.result.config.decrypted);
    check('NetMod: vless صحيح', text.startsWith('vless://') && text.includes('nm.example.com'), text);
  }

  // --- SSC
  res = analyze(
    buildSsc({ g: 'CONNECT s.example.com:443', l: 'sni.example.com' }, 'a'.repeat(16) + 'b'.repeat(16)),
    'sample.ssc'
  );
  check('SSC: يُفكّ', res.ok && res.format === 'ssc', JSON.stringify(res.attempts));
  if (res.ok && res.result) {
    const profile = res.result.config.CONFIGS[0];
    check(
      'SSC: البايلود',
      String(profile.PAYLOAD || '').includes('CONNECT s.example.com'),
      String(profile.PAYLOAD)
    );
    check('SSC: SNI', profile.SNI_OR_HOST === 'sni.example.com', String(profile.SNI_OR_HOST));
  }

  // --- SSC AEAD fields (USERNAME/PASSWORD decrypted + empty PAYLOAD/PROXY_PORT stripped of 16-byte tag)
  {
    const userKey = 'fa4065e5180941da9054f98ce5f9198b';
    const nonceHex = [...userKey.slice(16, 32)].reverse().join('') + '68' + userKey.slice(0, 16);
    const innerNonce = Buffer.from(nonceHex, 'hex').subarray(0, 8);
    const encField = (val: string) => sscAead(Buffer.from(val, 'utf8'), ssc.L3_KEY, innerNonce).toString('hex');
    const aeadProfile = {
      b: userKey,
      e: 'Slow DNS',
      f: true,
      g: encField(''),
      i: encField(''),
      j: 'TLS',
      k: true,
      l: 'lb-sg.hostipv4.net',
      m: 22,
      o: encField('sshsuper-hsgsg'),
      p: encField('8080'),
      v: '8.8.8.8',
      w: 't-slowdns.lb-sg.hostipv4.net',
      x: '99104cc3858761a5df19d4de9b97d8813b03a690cad8a9d9990947c001abd96e_jGoJ',
    };
    const sscAeadBuf = Buffer.from(
      sscAead(Buffer.from(JSON.stringify({ a: [aeadProfile] }), 'utf8'), ssc.L1_KEY, ssc.FIXED_NONCE).toString('hex'),
      'utf8'
    );
    const aeadRes = analyze(sscAeadBuf, 'slowdns.ssc');
    const aeadProfileOut = aeadRes.result?.config?.CONFIGS?.[0] || {};
    const aeadSummary = buildSummary(aeadRes);
    check(
      'SSC AEAD: فك اليوزر والباسورد بدقة',
      aeadProfileOut.USERNAME === 'sshsuper-hsgsg' && aeadProfileOut.PASSWORD === '8080',
      JSON.stringify({ u: aeadProfileOut.USERNAME, p: aeadProfileOut.PASSWORD })
    );
    check(
      'SSC AEAD: البايلود والبورت الفارغان بدون بقايا التشفير',
      aeadProfileOut.PAYLOAD === '' && aeadProfileOut.PROXY_PORT === '' && !aeadSummary.payload,
      JSON.stringify({ payload: aeadProfileOut.PAYLOAD, proxyPort: aeadProfileOut.PROXY_PORT })
    );
    check(
      'SSC AEAD: الملخّص يطلّع السيرفر واليوزر والباسورد',
      aeadSummary.server === 'lb-sg.hostipv4.net' &&
        aeadSummary.user === 'sshsuper-hsgsg' &&
        aeadSummary.password === '8080',
      JSON.stringify({ s: aeadSummary.server, u: aeadSummary.user, p: aeadSummary.password })
    );
  }

  // --- Dark
  res = analyze(buildDark(), 'sample.dark');
  check('Dark: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));
  if (res.ok && res.result) {
    const inner = JSON.stringify(res.result.decryptedLockedConfig.DecryptedInnerConfig);
    check('Dark: ssh host', inner.includes('5.6.7.8'), inner.slice(0, 200));
    check('Dark: sni', inner.includes('cdn.example.com'), inner.slice(0, 200));
  }

  // --- Dark VLESS (UUID inside vnext[0].users[0].id as parsed object)
  const testUuid = '123e4567-e89b-12d3-a456-426614174000';
  const vlessJson = {
    outbounds: [
      {
        protocol: 'vless',
        settings: {
          vnext: [
            {
              address: 'vless.real.example',
              port: 443,
              users: [{ id: testUuid, encryption: 'none', flow: 'xtls-rprx-vision' }],
            },
          ],
        },
        streamSettings: {
          network: 'ws',
          security: 'tls',
          tlsSettings: { serverName: 'sni.real.example' },
          wsSettings: { path: '/ws', headers: { Host: 'ws.real.example' } },
        },
      },
    ],
  };
  const darkVlessInner = {
    EncryptedV2RayConfig: aesCfbEncrypt(Buffer.from(JSON.stringify(vlessJson), 'utf8'), dark.INNER_KEY, dark.IV),
    SshConfig: { IsLocked: true, Host: '' },
  };
  const darkVlessOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(darkVlessInner), dark.INNER_KEY, dark.IV),
  };
  const darkVlessBuf = Buffer.from(
    JSON.stringify({
      name: 'VLESS-Test',
      encryptedLockedConfig: aesCfbEncrypt(mpPack(darkVlessOuter), dark.OUTER_KEY, dark.IV).toString('base64'),
    }),
    'utf8'
  );
  res = analyze(darkVlessBuf, 'vless.dark');
  summary = buildSummary(res);
  const vlessHtml = toTelegramHtml(res, summary);
  check('Dark VLESS: UUID في الملخّص', summary.uuid === testUuid, String(summary.uuid));
  check('Dark VLESS: UUID في HTML', vlessHtml.includes(testUuid), vlessHtml);
  check(
    'Dark VLESS: UUID في رابط vless://',
    Boolean(summary.final.links[0]?.startsWith(`vless://${testUuid}@`)),
    String(summary.final.links[0])
  );
  check(
    'Dark VLESS: UUID في إعداد Xray',
    summary.final.xray?.outbounds?.[0]?.settings?.vnext?.[0]?.users?.[0]?.id === testUuid,
    JSON.stringify(summary.final.xray?.outbounds?.[0]?.settings)
  );

  // --- Dark VMess (UUID inside vnext[0].users[0].id)
  const vmessUuid = '987e6543-e21b-12d3-a456-426614174999';
  const vmessJson = {
    outbounds: [
      {
        protocol: 'vmess',
        settings: {
          vnext: [
            {
              address: 'vmess.real.example',
              port: 8443,
              users: [{ id: vmessUuid, alterId: 2, security: 'aes-128-gcm' }],
            },
          ],
        },
        streamSettings: { network: 'ws', security: 'tls' },
      },
    ],
  };
  const darkVmessInner = {
    EncryptedV2RayConfig: aesCfbEncrypt(Buffer.from(JSON.stringify(vmessJson), 'utf8'), dark.INNER_KEY, dark.IV),
  };
  const darkVmessOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(darkVmessInner), dark.INNER_KEY, dark.IV),
  };
  const darkVmessBuf = Buffer.from(
    JSON.stringify({
      name: 'VMESS-Test',
      encryptedLockedConfig: aesCfbEncrypt(mpPack(darkVmessOuter), dark.OUTER_KEY, dark.IV).toString('base64'),
    }),
    'utf8'
  );
  res = analyze(darkVmessBuf, 'vmess.dark');
  summary = buildSummary(res);
  check('Dark VMess: UUID في الملخّص', summary.uuid === vmessUuid, String(summary.uuid));
  check('Dark VMess: UUID في HTML', toTelegramHtml(res, summary).includes(vmessUuid));
  const vmessLinkPayload = summary.final.links[0]?.startsWith('vmess://')
    ? JSON.parse(Buffer.from(summary.final.links[0].slice('vmess://'.length), 'base64').toString('utf8'))
    : null;
  check('Dark VMess: UUID في رابط vmess://', vmessLinkPayload?.id === vmessUuid, JSON.stringify(vmessLinkPayload));

  // --- Dark SSH with decoy proxyHost 1.1.1.1:8080 and real EncryptedSshConfig after empty SshConfig
  const darkSshInner = {
    EncryptedSshConfig: aesCfbEncrypt(
      Buffer.from(JSON.stringify({ Host: 'ssh.realserver.net', Port: 2222, Username: 'alice', Password: 'pw!' }), 'utf8'),
      dark.INNER_KEY,
      dark.IV
    ),
    SshConfig: { Host: '', Port: 0 },
  };
  const darkSshOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(darkSshInner), dark.INNER_KEY, dark.IV),
  };
  const darkSshBuf = Buffer.from(
    JSON.stringify({
      name: 'SSH-Real',
      injectConfig: { proxyHost: '1.1.1.1', proxyPort: 8080, payload: 'GET / HTTP/1.1[crlf][crlf]' },
      encryptedLockedConfig: aesCfbEncrypt(mpPack(darkSshOuter), dark.OUTER_KEY, dark.IV).toString('base64'),
    }),
    'utf8'
  );
  res = analyze(darkSshBuf, 'ssh.dark');
  summary = buildSummary(res);
  check('Dark SSH: الهوست الحقيقي مش 1.1.1.1', summary.server === 'ssh.realserver.net', String(summary.server));
  check('Dark SSH: البورت الحقيقي مش 8080', summary.port === 2222, String(summary.port));
  check('Dark SSH: اليوزر صح', summary.user === 'alice', String(summary.user));
  check('Dark SSH: الباسورد صح', summary.password === 'pw!', String(summary.password));
  check('Dark SSH: Proxy محفوظ لوحده', summary.proxy === '1.1.1.1:8080', String(summary.proxy));

  // --- EHI SSH with proxyHost 1.1.1.1 / proxyPort 8080 alongside real configHost/configPort
  res = analyze(
    buildEhi({
      proxyHost: '1.1.1.1',
      proxyPort: 8080,
      configHost: 'real-ssh.example.org',
      configPort: 22,
      configUsername: 'bob',
      configPassword: 'secret',
    }),
    'proxy-decoy.ehi'
  );
  summary = buildSummary(res);
  check('EHI SSH: الهوست الحقيقي يتغلب على proxy 1.1.1.1', summary.server === 'real-ssh.example.org', String(summary.server));
  check('EHI SSH: البورت الحقيقي يتغلب على proxyPort 8080', Number(summary.port) === 22, String(summary.port));

  // --- Generic (socks list)
  res = analyze(Buffer.from('1.1.1.1:1080\nuser:pass@2.2.2.2:8080\n# comment\n', 'utf8'), 'list.txt');
  check('Generic: قائمة سوكس', res.findings.ssl.length === 2, JSON.stringify(res.findings.ssl));

  // --- HTML output sanity
  res = analyze(buildEhi(ehiCfg), 'x.ehi');
  const htmlOut = toTelegramHtml(res, buildSummary(res));
  check('HTML: يحتوي الهوست', htmlOut.includes('server.example.com'));
  check('HTML: بدون HTML خام', !htmlOut.includes('<script'));

  // --- Triple base64
  const nested = Buffer.from(
    Buffer.from(buildEhi(ehiCfg).toString('base64'), 'utf8').toString('base64'),
    'utf8'
  ).toString('base64');
  res = analyze(Buffer.from(nested, 'utf8'), 'nested.b64');
  check('Base64 متعدد الطبقات', res.ok && res.format === 'ehi', JSON.stringify(res.attempts).slice(-160));

  // --- HC modern HCCFG fallback without crash
  const hcModernOuter = Buffer.from(JSON.stringify({ a: 'HCCFG', b: 'vless://user@1.2.3.4:443' }), 'utf8');
  const hcModernCt = chacha20LegacyXor(hcModernOuter, hc.KEY_FILE, hc.STATIC_NONCE, 1n);
  const hcModernHex = Buffer.concat([hcModernCt, randomBytes(16)]).toString('hex');
  const hcModernRaw = Buffer.allocUnsafe(hcModernHex.length);
  for (let i = 0; i < hcModernHex.length; i++) {
    hcModernRaw[i] = hcModernHex.charCodeAt(i) ^ hc.OUTER_XOR_KEY[i % hc.OUTER_XOR_KEY.length];
  }
  res = analyze(hcModernRaw, 'modern.hc');
  check(
    'HC modern: fallback عام بدون كراش',
    !res.ok && res.format === 'generic' && res.attempts.some((a) => a.format === 'hc'),
    JSON.stringify(res.attempts)
  );

  // --- Dark file variants: BOM + trailing null + PascalCase EncryptedLockedConfig
  const darkBaseObj = JSON.parse(buildDark().toString('utf8'));
  const darkBomBuf = Buffer.concat([
    Buffer.from('\uFEFF', 'utf8'),
    Buffer.from(JSON.stringify({ EncryptedLockedConfig: darkBaseObj.encryptedLockedConfig }), 'utf8'),
    Buffer.from([0x00, 0x00]),
  ]);
  res = analyze(darkBomBuf, 'bom-pascal.dark');
  check('Dark BOM/PascalCase: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: gzipped .dark file
  res = analyze(zlib.gzipSync(buildDark()), 'compressed.dark');
  check('Dark gzip: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: raw binary AES-CFB encrypted outer msgpack (no JSON wrapper)
  const rawDarkInner = {
    SshConfig: { Host: 'raw.dark.example', Port: 2200, Username: 'u', Password: 'p' },
  };
  const rawDarkOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(rawDarkInner), dark.INNER_KEY, dark.IV),
  };
  const rawDarkBuf = aesCfbEncrypt(mpPack(rawDarkOuter), dark.OUTER_KEY, dark.IV);
  res = analyze(rawDarkBuf, 'raw-binary.dark');
  summary = buildSummary(res);
  check('Dark raw binary: يُفكّ', res.ok && res.format === 'dark' && summary.server === 'raw.dark.example', JSON.stringify({ ok: res.ok, server: summary.server, attempts: res.attempts }));

  // --- NetMod Common[] (Trojan) structured summary + link + clean HTML-stripped note
  const nmCommon = {
    Common: [
      {
        Alpn: 'none',
        AlterID: 0,
        FakeType: 'none',
        FingerPrint: 'chrome',
        Host: '',
        Hostname: '95.111.197.114',
        Locked: true,
        Opts: JSON.stringify({
          prevent_wifi: false,
          note: '<h1><strong>Test Server</strong></h1><h3>Expired On 2026.10.01</h3>',
        }),
        Password: 'test-trojan-password',
        Path: '',
        Port: 443,
        Protocol: 'trojan',
        Remark: 'Sample Trojan Server',
        SNI: 'zoom.us',
        TLSType: 'tls',
        TransferProtocol: 'tcp',
      },
    ],
    'Version Android': 635,
    'Prevent Root': false,
  };
  const nmCt = aesEcbEncrypt(Buffer.from(JSON.stringify(nmCommon), 'utf8'), Buffer.from('<n3t5yn4^n3tm0d>', 'ascii'));
  res = analyze(Buffer.from(nmCt.toString('base64'), 'utf8'), 'sample-common.nm');
  summary = buildSummary(res);
  const nmHtml = toTelegramHtml(res, summary);
  check('NetMod Common: يُفكّ ومنظّم', res.ok && summary.protocol === 'TROJAN' && summary.server === '95.111.197.114', JSON.stringify(summary));
  check('NetMod Common: رابط trojan:// بدون JSON خام', Boolean(summary.links[0]?.startsWith('trojan://test-trojan-password@95.111.197.114:443')), JSON.stringify(summary.links));
  check('NetMod Common: الملاحظة بدون HTML خام', nmHtml.includes('Test Server') && !nmHtml.includes('<strong>') && !nmHtml.includes('&lt;strong&gt;'), nmHtml);
  check('NetMod Common: اسم السيرفر و Fingerprint و SNI', summary.name === 'Sample Trojan Server' && summary.sni === 'zoom.us' && summary.fingerprint === 'chrome', JSON.stringify(summary));

  // --- Dark file variant: msgpack fixext 4 timestamp (0xd6 0xff <u32>)
  const tsBytes = Buffer.alloc(6);
  tsBytes[0] = 0xd6;
  tsBytes[1] = 0xff;
  tsBytes.writeUInt32BE(1790000000, 2);
  const darkTsInner = Buffer.concat([
    Buffer.from([0x82]),
    mpPack('Expiry'), tsBytes,
    mpPack('SshConfig'), mpPack({ Host: 'ts.dark.example', Port: 2222, Username: 'u', Password: 'p' }),
  ]);
  const darkTsOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(darkTsInner, dark.INNER_KEY, dark.IV),
  };
  const darkTsBuf = Buffer.from(
    JSON.stringify({ encryptedLockedConfig: aesCfbEncrypt(mpPack(darkTsOuter), dark.OUTER_KEY, dark.IV).toString('base64') }),
    'utf8'
  );
  res = analyze(darkTsBuf, 'timestamp.dark');
  summary = buildSummary(res);
  check('Dark msgpack fixext timestamp: يُفكّ', res.ok && summary.server === 'ts.dark.example', JSON.stringify({ ok: res.ok, server: summary.server, attempts: res.attempts }));

  // --- Dark file variant: line-wrapped darktunnel:// link with binary prefix
  const b64Wrapped = buildDark().toString('base64').replace(/(.{40})/g, '$1\r\n');
  const wrappedDarkBuf = Buffer.concat([Buffer.from([0x80, 0xff]), Buffer.from(`darktunnel://${b64Wrapped}#lbl`, 'utf8')]);
  res = analyze(wrappedDarkBuf, 'wrapped.dark');
  check('Dark wrapped/prefixed URI file: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: URL-encoded darktunnel:// link with trailing #label saved as .dark file
  const darkLinkEncoded =
    'DarkTunnel://' +
    encodeURIComponent(buildDark().toString('base64')) +
    '#MyLabel';
  res = analyze(Buffer.from(darkLinkEncoded, 'utf8'), 'link-file.dark');
  check('Dark URI file: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: fully URL-encoded scheme darktunnel%3A%2F%2F
  const darkFullyUrlEnc = 'darktunnel%3A%2F%2F' + encodeURIComponent(buildDark().toString('base64'));
  res = analyze(Buffer.from(darkFullyUrlEnc, 'utf8'), 'urlenc.dark');
  check('Dark URL-encoded scheme: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: double-encoded JSON string
  const darkDoubleJson = JSON.stringify(buildDark().toString('utf8'));
  res = analyze(Buffer.from(darkDoubleJson, 'utf8'), 'double-json.dark');
  check('Dark double-encoded JSON: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: darktunnel:// wrapping gzipped JSON
  const darkGzipUri = 'darktunnel://' + zlib.gzipSync(buildDark()).toString('base64');
  res = analyze(Buffer.from(darkGzipUri, 'utf8'), 'gzip-uri.dark');
  check('Dark gzipped URI: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: quoted standalone base64
  const darkQuotedB64 = `"${buildDark().toString('base64')}"`;
  res = analyze(Buffer.from(darkQuotedB64, 'utf8'), 'quoted-b64.dark');
  check('Dark quoted base64: يُفكّ', res.ok && res.format === 'dark', JSON.stringify(res.attempts));

  // --- Dark file variant: prepended 16-byte random IV inside encryptedLockedConfig
  const prepIv = randomBytes(16);
  const prepInner = { SshConfig: { Host: 'prepiv.dark.example', Port: 22, Username: 'u', Password: 'p' } };
  const prepOuter = {
    LockedAppConfig: { App: 'DarkTunnel', Version: 3 },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(prepInner), dark.INNER_KEY, dark.IV),
  };
  const prepPayload = Buffer.concat([prepIv, aesCfbEncrypt(mpPack(prepOuter), dark.OUTER_KEY, prepIv)]);
  res = analyze(Buffer.from(JSON.stringify({ encryptedLockedConfig: prepPayload.toString('base64') }), 'utf8'), 'prep-iv.dark');
  summary = buildSummary(res);
  check('Dark prepended IV: يُفكّ', res.ok && summary.server === 'prepiv.dark.example', JSON.stringify({ ok: res.ok, server: summary.server, attempts: res.attempts }));

  // --- Dark file variant: double-wrapped outer container inside EncryptedLockedConfig (real-world .dark fix)
  const dwInner = {
    SshConfig: { Host: 'dw.real.example', Port: '442', Username: 'dwuser', Password: 'dwpass' },
    InjectConfig: { ProxyHost: 'localhost', ProxyPort: '8080', Payload: 'GET / HTTP/1.1[crlf][crlf]' },
  };
  const dwMiddle = {
    LockedAppConfig: { VersionName: '1.0.26', TunnelType: 'SSH' },
    EncryptedLockedConfig: aesCfbEncrypt(mpPack(dwInner), dark.INNER_KEY, dark.IV),
  };
  const dwOuterEnc = aesCfbEncrypt(mpPack(dwMiddle), dark.OUTER_KEY, dark.IV);
  const dwWrapper = mpPack({ EncryptedLockedConfig: dwOuterEnc });
  res = analyze(dwWrapper, 'double-wrapped.dark');
  summary = buildSummary(res);
  check(
    'Dark double-wrapped: يفك الطبقة الحقيقية',
    res.ok &&
      summary.server === 'dw.real.example' &&
      Number(summary.port) === 442 &&
      summary.user === 'dwuser' &&
      summary.password === 'dwpass',
    JSON.stringify({ ok: res.ok, server: summary.server, port: summary.port, user: summary.user })
  );

  // --- EHI file variant: trailing footer bytes after container payload
  const ehiWithFooter = Buffer.concat([buildEhi(ehiCfg), randomBytes(13)]);
  res = analyze(ehiWithFooter, 'footer.ehi');
  check('EHI trailing bytes: يُفكّ', res.ok && res.format === 'ehi', JSON.stringify(res.attempts));

  // --- EHI file variant: gzipped .ehi file
  res = analyze(zlib.gzipSync(buildEhi(ehiCfg)), 'compressed.ehi');
  check('EHI gzip: يُفكّ', res.ok && res.format === 'ehi', JSON.stringify(res.attempts));

  // --- EHI file variant: raw payload (no header) with 2-part iv:ct outer split
  {
    const innerIv = randomBytes(16);
    const pt = Buffer.from(JSON.stringify(ehiCfg), 'utf8');
    const padLen = (4 - (pt.length % 4)) % 4;
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(pt.length, 0);
    const xx = xxteaEncrypt(Buffer.concat([pt, Buffer.alloc(padLen), lenBuf]), ehi.XXTEA_KEY);
    const innerCt = aesCbcEncrypt(xx, ehi.L2_KEY, innerIv);
    const twoPart = Buffer.from(`${innerIv.toString('base64')}:${innerCt.toString('base64')}`, 'utf8');
    const rawEhiPayload = aesCbcEncrypt(twoPart, ehi.L1_KEY, Buffer.from(ehi.OUTER_IVS[0][1], 'hex'));
    res = analyze(rawEhiPayload, 'raw-2part.ehi');
    check('EHI raw + 2-part: يُفكّ', res.ok && res.format === 'ehi', JSON.stringify(res.attempts));
  }

  // --- Zlib decompression bomb safety (12MB zeroes compressed)
  try {
    const bomb = zlib.deflateSync(Buffer.alloc(12 * 1024 * 1024, 0));
    analyze(bomb, 'bomb.hc');
    check('حماية من zlib bomb بدون كراش', true);
  } catch (exc: any) {
    check('حماية من zlib bomb بدون كراش', false, String(exc));
  }

  // --- Random junk without crash
  try {
    analyze(randomBytes(3000), 'junk.bin');
    check('ملف عشوائي بدون كراش', true);
  } catch (exc: any) {
    check('ملف عشوائي بدون كراش', false, String(exc));
  }

  // --- Community formats + universal auto-detection engine
  const commCfg = {
    name: 'Comm Node',
    host: 'comm.example.com',
    port: 8443,
    username: 'cuser',
    password: 'cpass',
    payload: 'CONNECT [host_port] HTTP/1.1[crlf][crlf]',
  };
  const commJson = Buffer.from(JSON.stringify(commCfg), 'utf8');
  const rc4 = (key: Buffer, data: Buffer): Buffer => {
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
    let a = 0;
    j = 0;
    for (let k = 0; k < data.length; k++) {
      a = (a + 1) & 255;
      j = (j + S[a]) & 255;
      const t = S[a];
      S[a] = S[j];
      S[j] = t;
      out[k] = data[k] ^ S[(S[a] + S[j]) & 255];
    }
    return out;
  };

  const commCases: Array<[string, string, Buffer, string]> = [
    ['WyrHub: AES-256-ECB بمفتاح md5hex', 'w.wyr', aesEcbEncrypt(commJson, Buffer.from(crypto.createHash('md5').update('wyrhub').digest('hex'), 'ascii')), 'wyrhub'],
    ['NPV Tunnel: gzip + base64', 'n.npvt', Buffer.from(zlib.gzipSync(commJson).toString('base64')), 'npvt'],
    [
      'HA Tunnel: XOR ببايت واحد',
      'h.hat',
      (() => {
        const b = Buffer.alloc(commJson.length);
        for (let i = 0; i < commJson.length; i++) b[i] = commJson[i] ^ 0x5a;
        return b;
      })(),
      'hat',
    ],
    ['SocksIP: RC4 بمفتاح التطبيق', 's.sip', rc4(Buffer.from('socksip'), commJson), 'sip'],
    [
      'Sandok: AES-128-CBC IV صفر',
      's.nur',
      aesCbcEncrypt(commJson, crypto.createHash('md5').update('sandok').digest(), Buffer.alloc(16)),
      'sandok',
    ],
    ['NoobDev: XXTEA بمفتاح md5', 'n.maya', xxteaEncrypt(commJson, crypto.createHash('md5').update('noobdev').digest()), 'noobdev'],
    ['Prince: AES-256-ECB بمفتاح sha256', 'p.bdnet', aesEcbEncrypt(commJson, cryptoUtils.sha256('prince')), 'prince'],
    ['TLS Tunnel: JSON صريح', 't.tls', commJson, 'tls'],
  ];

  for (const [label, fname, buf, expected] of commCases) {
    res = analyze(buf, fname);
    summary = buildSummary(res);
    check(
      label,
      res.ok && res.format === expected && summary.server === 'comm.example.com',
      JSON.stringify({ fmt: res.format, server: summary.server, attempts: res.attempts.slice(0, 2) })
    );
  }

  // Unknown extension -> auto detect
  res = analyze(Buffer.from(commJson.toString('base64'), 'utf8'), 'mystery.unknownext');
  check('اكتشاف تلقائي: امتداد مجهول', res.ok, JSON.stringify(res.attempts.slice(0, 3)));
  summary = buildSummary(res);
  check('اكتشاف تلقائي: استخراج السيرفر', summary.server === 'comm.example.com', String(summary.server));

  return { ok: checks.every((c) => c.ok), checks };
}

const isDirectRun =
  process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];

if (isDirectRun) {
  const { ok, checks } = runSelfTests();
  for (const c of checks) {
    console.log(`${c.ok ? '✅' : '❌'} ${c.label}${c.detail ? ' ' + c.detail : ''}`);
  }
  console.log('\n' + (ok ? 'كل الاختبارات نجحت ✅' : 'فيه اختبارات فاشلة ❌'));
  process.exit(ok ? 0 : 1);
}
