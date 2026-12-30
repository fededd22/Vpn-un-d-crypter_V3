import path from 'node:path';
import { analyze, buildSummary, toTelegramHtml } from './vpnunpack/index.js';

export interface BotState {
  mode: 'public' | 'private';
  allowed: Set<number>;
  users: Set<number>;
  stats: {
    files: number;
    texts: number;
    fails: number;
  };
  telegramConnected: boolean;
  botUsername: string | null;
  botFirstName: string | null;
  modeUpdatedAt: string | null;
}

const MAX_FILE_MB = parseInt(process.env.MAX_FILE_MB || '8', 10) || 8;
const RATE_LIMIT_FILES = parseInt(process.env.RATE_LIMIT_FILES || '12', 10) || 12;
const RATE_LIMIT_WINDOW = parseInt(process.env.RATE_LIMIT_WINDOW || '300', 10) || 300;

function sanitizeHttpUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
  } catch {
    return '';
  }
  return '';
}

export const CHANNEL_URL = sanitizeHttpUrl(process.env.CHANNEL_URL || '');
export const BOT_LIMITS = {
  maxFileMb: MAX_FILE_MB,
  rateLimitFiles: RATE_LIMIT_FILES,
  rateLimitWindow: RATE_LIMIT_WINDOW,
};

const parsedAdmins = (process.env.ADMIN_IDS || '')
  .replace(/\s+/g, '')
  .split(',')
  .filter((x) => /^\d+$/.test(x))
  .map((x) => Number(x));
export const ADMIN_IDS = new Set<number>(parsedAdmins.length ? parsedAdmins : []);

// In-memory state (shared between Telegram bot and Web Admin interface)
export const botState: BotState = {
  mode: 'public',
  allowed: new Set<number>(),
  users: new Set<number>(),
  stats: { files: 0, texts: 0, fails: 0 },
  telegramConnected: false,
  botUsername: null,
  botFirstName: null,
  modeUpdatedAt: null,
};

export function setBotMode(mode: 'public' | 'private'): void {
  botState.mode = mode;
  botState.modeUpdatedAt = new Date().toISOString();
}

export function addAllowedUser(userId: number): void {
  botState.allowed.add(userId);
}

export function removeAllowedUser(userId: number): boolean {
  return botState.allowed.delete(userId);
}

export function getAllowedUsers(): number[] {
  return [...botState.allowed].sort((a, b) => a - b);
}

export function getKnownUsers(): number[] {
  return [...botState.users].sort((a, b) => a - b);
}

const usage = new Map<number, number[]>();

function isAdmin(userId: number): boolean {
  return ADMIN_IDS.has(userId);
}

function canUse(userId: number): boolean {
  if (isAdmin(userId)) return true;
  if (botState.mode === 'public') return true;
  return botState.allowed.has(userId);
}

function rateOk(userId: number): boolean {
  const now = Date.now() / 1000;
  const bucket = (usage.get(userId) || []).filter((t) => now - t <= RATE_LIMIT_WINDOW);
  if (bucket.length >= RATE_LIMIT_FILES) {
    usage.set(userId, bucket);
    return false;
  }
  bucket.push(now);
  usage.set(userId, bucket);
  return true;
}

const SUPPORTED =
  '📦 <b>الملفات المدعومة</b>\n' +
  '• <code>.ehi</code> · <code>.ehil</code> — HTTP Injector\n' +
  '• <code>.hc</code> — HTTP Custom\n' +
  '• <code>.ssc</code> — SSH Custom\n' +
  '• <code>.nm</code> أو <code>nm-xxx://</code> — NetMod\n' +
  '• <code>.dark</code> أو <code>darktunnel://</code> — Dark Tunnel\n' +
  '• <code>.npvt</code> · <code>.npvtsub</code> — NPV Tunnel\n' +
  '• <code>.hat</code> — HA Tunnel\n' +
  '• <code>.sip</code> — SocksIP\n' +
  '• <code>.tls</code> — TLS Tunnel\n' +
  '• <code>.wyr</code> · <code>.int</code> — WyrHub VPNs\n' +
  '• <code>.7net</code> · <code>.xhypher</code> · <code>.tcx</code> — Renz VPNs\n' +
  '• <code>.nur</code> · <code>.tx</code> · <code>.ultra</code> — Sandok VPNs\n' +
  '• <code>.maya</code> · <code>.roy</code> · <code>.ar</code> — NoobDev VPNs\n' +
  '• <code>.bdnet</code> · <code>.apnalite</code> · <code>.hxt</code> — Prince VPNs\n' +
  '• أي ملف أو صيغة جديدة → اكتشاف تلقائي (Auto Detect) يفكّها\n' +
  '• أي ملف/نص تاني → استخراج عام (SSH · روابط · socks/ip:port · payload)';

function modeLine(): string {
  if (botState.mode === 'public') {
    return '🌐 <b>الوضع:</b> عام — أي حد يقدر يستخدم البوت';
  }
  return `🔒 <b>الوضع:</b> خاص — المسموح ليهم ${botState.allowed.size} مستخدم غير الأدمن`;
}

function adminKeyboard() {
  return {
    inline_keyboard: [
      [
        {
          text: botState.mode === 'public' ? '🌐 عام ✅' : '🌐 خلّيه عام',
          callback_data: 'mode:public',
        },
        {
          text: botState.mode === 'private' ? '🔒 خاص ✅' : '🔒 خلّيه خاص',
          callback_data: 'mode:private',
        },
      ],
      [
        { text: '📊 إحصائيات', callback_data: 'adm:stats' },
        { text: '👥 المسموح لهم', callback_data: 'adm:users' },
      ],
      [{ text: '📣 رسالة جماعية', callback_data: 'adm:bc_info' }],
    ],
  };
}

function menuKeyboard() {
  const rows: any[] = [[{ text: '📖 إزاي أستخدمه', callback_data: 'help' }]];
  if (CHANNEL_URL && CHANNEL_URL !== 'https://t.me/') {
    rows.push([{ text: '📢 القناة', url: CHANNEL_URL }]);
  }
  return { inline_keyboard: rows };
}

export async function broadcastToUsers(
  body: string,
  excludeUserId?: number
): Promise<{ sent: number; failed: number; total: number; telegramConnected: boolean }> {
  const token = (process.env.BOT_TOKEN || '').trim();
  const targets = [...botState.users].filter((u) => (excludeUserId ? u !== excludeUserId : true));
  if (!token || !botState.telegramConnected) {
    return { sent: 0, failed: 0, total: targets.length, telegramConnected: false };
  }
  let sent = 0;
  let failed = 0;
  for (const uid of targets) {
    try {
      const resp = await tgCall(token, 'sendMessage', { chat_id: uid, text: body });
      if (resp?.ok) sent++;
      else failed++;
    } catch {
      failed++;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  return { sent, failed, total: targets.length, telegramConnected: true };
}

async function tgCall(token: string, method: string, body: Record<string, any>) {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return {
      ok: false,
      error_code: res.status,
      description: `Non-JSON response from Telegram (${res.status})`,
    };
  }
}

async function tgSendDocument(
  token: string,
  chatId: number,
  filename: string,
  content: Buffer,
  caption: string
) {
  const form = new FormData();
  form.append('chat_id', String(chatId));
  form.append('caption', caption);
  form.append('document', new Blob([new Uint8Array(content)]), filename);
  await fetch(`https://api.telegram.org/bot${token}/sendDocument`, {
    method: 'POST',
    body: form,
  });
}

async function tgDownloadFile(token: string, fileId: string): Promise<Buffer> {
  const info = await tgCall(token, 'getFile', { file_id: fileId });
  const filePath = info?.result?.file_path;
  if (!filePath) throw new Error('missing file_path');
  const res = await fetch(`https://api.telegram.org/file/bot${token}/${filePath}`);
  if (!res.ok) throw new Error(`download failed: ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

async function handleStart(token: string, chatId: number, userId: number) {
  botState.users.add(userId);
  let text =
    '👋 <b>بوت فك تشفير إعدادات VPN</b>\n\n' +
    'ابعتلي ملف أو نص مشفّر وأنا أطلّعلك الإعدادات جوّاه:\n' +
    'السيرفر · البورت · اليوزر · الباسورد · البايلود · SNI · الروابط\n\n' +
    `${SUPPORTED}\n\n` +
    '⚠️ للاستخدام الشخصي على إعداداتك أنت. الملفات مش بتتخزّن بعد الفك.';

  if (isAdmin(userId)) {
    text +=
      '\n\n👑 <b>أنت المتحكّم في البوت</b>\n' +
      `${modeLine()}\n\n` +
      '<b>الأوامر:</b>\n' +
      '/panel — لوحة التحكم\n' +
      '/public — يبقى عام للكل\n' +
      '/private — يبقى خاص بيك\n' +
      '/allow ايدي — تضيف حد في الوضع الخاص\n' +
      '/deny ايدي — تشيله\n' +
      '/users — قائمة المسموح ليهم\n' +
      '/broadcast نص — رسالة لكل اللي استخدموا البوت';
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text,
      parse_mode: 'HTML',
      reply_markup: adminKeyboard(),
    });
    return;
  }
  if (!canUse(userId)) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '🔒 البوت خاص دلوقتي — الاستخدام مقفول.\nلو محتاج إذن، كلّم صاحب البوت.',
    });
    return;
  }
  await tgCall(token, 'sendMessage', {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    reply_markup: menuKeyboard(),
  });
}

async function handleUpdate(token: string, update: any) {
  if (update.callback_query) {
    const q = update.callback_query;
    const userId = q.from?.id;
    const chatId = q.message?.chat?.id;
    const msgId = q.message?.message_id;
    const data = String(q.data || '');

    if (data === 'help') {
      await tgCall(token, 'answerCallbackQuery', { callback_query_id: q.id });
      if (chatId && userId) await handleStart(token, chatId, userId);
      return;
    }
    if (!userId || !isAdmin(userId)) {
      await tgCall(token, 'answerCallbackQuery', {
        callback_query_id: q.id,
        text: 'الأزرار دي للأدمن بس',
        show_alert: true,
      });
      return;
    }
    await tgCall(token, 'answerCallbackQuery', { callback_query_id: q.id });
    let text = '';
    if (data === 'mode:public') {
      setBotMode('public');
      text = '👑 <b>لوحة تحكم البوت</b>\n\n🌐 <b>الوضع:</b> عام — أي حد يقدر يستخدم البوت';
    } else if (data === 'mode:private') {
      setBotMode('private');
      text = `👑 <b>لوحة تحكم البوت</b>\n\n🔒 <b>الوضع:</b> خاص — المسموح ليهم ${botState.allowed.size} مستخدم غير الأدمن`;
    } else if (data === 'adm:stats') {
      text =
        '📊 <b>إحصائيات</b>\n' +
        `${modeLine()}\n` +
        `ملفات: ${botState.stats.files}\n` +
        `نصوص: ${botState.stats.texts}\n` +
        `فشل: ${botState.stats.fails}\n` +
        `مستخدمين: ${botState.users.size}`;
    } else if (data === 'adm:users') {
      const lines = getAllowedUsers().map((u) => `• <code>${u}</code>`);
      text =
        '👥 <b>المسموح ليهم في الوضع الخاص</b>\n' +
        (lines.length ? lines.join('\n') : '(مفيش حد متضاف حالياً)') +
        '\n\nللإضافة: <code>/allow ايدي</code>\nللحذف: <code>/deny ايدي</code>';
    } else if (data === 'adm:bc_info') {
      text = '📣 <b>رسالة جماعية</b>\n\nاكتب: <code>/broadcast نص الرسالة</code>';
    }
    if (text && chatId && msgId) {
      await tgCall(token, 'editMessageText', {
        chat_id: chatId,
        message_id: msgId,
        text,
        parse_mode: 'HTML',
        reply_markup: adminKeyboard(),
      });
    }
    return;
  }

  const msg = update.message;
  if (!msg) return;
  const chatId = msg.chat?.id;
  const userId = msg.from?.id;
  if (!chatId || !userId) return;

  if (msg.document) {
    if (!canUse(userId)) {
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: '🔒 البوت خاص دلوقتي — الاستخدام مقفول.\nلو محتاج إذن، كلّم صاحب البوت.',
      });
      return;
    }
    if (!rateOk(userId)) {
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: '⏳ استنى شوية — بعتّ ملفات كتير في وقت قصير. جرّب بعد دقيقة.',
      });
      return;
    }
    if (msg.document.file_size && msg.document.file_size > MAX_FILE_MB * 1024 * 1024) {
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: `❌ الملف أكبر من ${MAX_FILE_MB} ميجا — مش هعرف أعالجه.`,
      });
      return;
    }
    const statusMsg = await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '⏳ بفك الملف…',
    });
    const statusId = statusMsg?.result?.message_id;
    let buf: Buffer;
    try {
      buf = await tgDownloadFile(token, msg.document.file_id);
    } catch {
      if (statusId) {
        await tgCall(token, 'editMessageText', {
          chat_id: chatId,
          message_id: statusId,
          text: '❌ مش قادر أنزّل الملف من تيليجرام — ابعتّه تاني.',
        });
      }
      return;
    }
    const filename = msg.document.file_name || 'file.bin';
    const result = analyze(buf, filename);
    botState.stats.files += 1;
    botState.users.add(userId);
    const summary = buildSummary(result);
    const hasFindings = ['links', 'ssh', 'hosts', 'ssl', 'payloads'].some(
      (k) => (result.findings as any)[k]?.length > 0
    );
    if (!result.ok && !hasFindings) {
      botState.stats.fails += 1;
      if (statusId) {
        await tgCall(token, 'editMessageText', {
          chat_id: chatId,
          message_id: statusId,
          text:
            '❌ مش قادر أفك الملف ده.\nممكن يكون نسخة مشفّرة بمفتاح خاص بالتطبيق، أو الملف ناقص.\nابعتلي اسم التطبيق والنسخة وأنا أحاول تاني.',
        });
      }
      return;
    }
    if (statusId) {
      await tgCall(token, 'editMessageText', {
        chat_id: chatId,
        message_id: statusId,
        text: toTelegramHtml(result, summary),
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      });
    }
    const baseName = path.parse(filename).name || 'config';
    if (result.json_text) {
      await tgSendDocument(
        token,
        chatId,
        `${baseName}-decrypted.json`,
        Buffer.from(result.json_text, 'utf8'),
        '📄 الإعدادات كاملة بصيغة JSON (الطبقات كلها)'
      );
    }
    if (summary.final?.configs?.length) {
      const payload = {
        configs: summary.final.configs,
        links: summary.final.links,
        notes: summary.final.notes,
        xray: summary.final.xray,
      };
      await tgSendDocument(
        token,
        chatId,
        `${baseName}-ready.json`,
        Buffer.from(JSON.stringify(payload, null, 2), 'utf8'),
        '✅ الإعداد النهائي الجاهز + إعداد Xray شغّال على 127.0.0.1:10808'
      );
      if (summary.final.links.length) {
        await tgSendDocument(
          token,
          chatId,
          `${baseName}-links.txt`,
          Buffer.from(summary.final.links.join('\n') + '\n', 'utf8'),
          '🔗 روابط المشاركة الجاهزة'
        );
      }
    }
    return;
  }

  const text = String(msg.text || '').trim();
  if (!text) return;

  if (text.startsWith('/start') || text.startsWith('/help')) {
    await handleStart(token, chatId, userId);
    return;
  }
  if (text.startsWith('/panel') && isAdmin(userId)) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text:
        `👑 <b>لوحة تحكم البوت</b>\n\n${modeLine()}\n\n` +
        'دوس على الزرار اللي تحبه، أو استخدم الأوامر:\n/public عام · /private خاص\n/allow ايدي · /deny ايدي · /users\n/broadcast نص',
      parse_mode: 'HTML',
      reply_markup: adminKeyboard(),
    });
    return;
  }
  if (text.startsWith('/stats') && isAdmin(userId)) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text:
        `📊 <b>إحصائيات</b>\n${modeLine()}\nملفات: ${botState.stats.files}\nنصوص: ${botState.stats.texts}\nفشل: ${botState.stats.fails}\nمستخدمين: ${botState.users.size}`,
      parse_mode: 'HTML',
      reply_markup: adminKeyboard(),
    });
    return;
  }
  if (text.startsWith('/public') && isAdmin(userId)) {
    setBotMode('public');
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '🌐 تمام — البوت بقى <b>عام</b>، أي حد يقدر يستخدمه.',
      parse_mode: 'HTML',
      reply_markup: adminKeyboard(),
    });
    return;
  }
  if (text.startsWith('/private') && isAdmin(userId)) {
    setBotMode('private');
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '🔒 تمام — البوت بقى <b>خاص</b>: أنت بس + اللي تضيفهم بـ /allow.',
      parse_mode: 'HTML',
      reply_markup: adminKeyboard(),
    });
    return;
  }
  if ((text.startsWith('/allow') || text.startsWith('/deny')) && isAdmin(userId)) {
    const arg = text.split(/\s+/)[1];
    const target =
      arg && /^-?\d+$/.test(arg) ? Number(arg) : msg.reply_to_message?.from?.id ?? null;
    if (target === null) {
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: 'اكتب الآيدي بعد الأمر أو اعمل reply على رسالة الشخص.',
      });
      return;
    }
    if (text.startsWith('/allow')) {
      botState.allowed.add(target);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: `✅ اتضاف: <code>${target}</code>`,
        parse_mode: 'HTML',
      });
    } else {
      botState.allowed.delete(target);
      await tgCall(token, 'sendMessage', {
        chat_id: chatId,
        text: `🚫 اتشال: <code>${target}</code>`,
        parse_mode: 'HTML',
      });
    }
    return;
  }
  if (text.startsWith('/users') && isAdmin(userId)) {
    const lines = [...botState.allowed].sort((a, b) => a - b).map((u) => `• <code>${u}</code>`);
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '👥 <b>المسموح ليهم في الوضع الخاص</b>\n' + (lines.length ? lines.join('\n') : '(مفيش حد متضاف)'),
      parse_mode: 'HTML',
    });
    return;
  }
  if (text.startsWith('/broadcast') && isAdmin(userId)) {
    const body = text.slice('/broadcast'.length).trim();
    if (!body) {
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'اكتب: /broadcast نص الرسالة' });
      return;
    }
    const targets = [...botState.users].filter((u) => u !== userId);
    if (!targets.length) {
      await tgCall(token, 'sendMessage', { chat_id: chatId, text: 'مفيش مستخدمين لسه.' });
      return;
    }
    const result = await broadcastToUsers(body, userId);
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: `📣 وصلت لـ ${result.sent} — فشل ${result.failed}`,
    });
    return;
  }

  if (text.startsWith('/')) return;
  if (!canUse(userId)) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '🔒 البوت خاص دلوقتي — الاستخدام مقفول.\nلو محتاج إذن، كلّم صاحب البوت.',
    });
    return;
  }
  if (text.length < 20) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: 'ابعتلي ملف الإعداد أو الرابط المشفّر كامل (nm-… / darktunnel:// / ssc://).',
    });
    return;
  }
  if (!rateOk(userId)) {
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '⏳ استنى شوية وجرّب تاني.',
    });
    return;
  }

  const result = analyze(Buffer.from(text, 'utf8'), '');
  botState.stats.texts += 1;
  botState.users.add(userId);
  const summary = buildSummary(result);
  const hasFindings = ['links', 'ssh', 'hosts', 'ssl', 'payloads'].some(
    (k) => (result.findings as any)[k]?.length > 0
  );
  if (!result.ok && !hasFindings) {
    botState.stats.fails += 1;
    await tgCall(token, 'sendMessage', {
      chat_id: chatId,
      text: '❌ النص مش صيغة معروفة عندي. جرّب تبعت الملف نفسه.',
    });
    return;
  }
  await tgCall(token, 'sendMessage', {
    chat_id: chatId,
    text: toTelegramHtml(result, summary),
    parse_mode: 'HTML',
    disable_web_page_preview: true,
  });
}

export function startTelegramBotIfConfigured(): void {
  const token = (process.env.BOT_TOKEN || '').trim();
  if (!token) {
    console.log('[vpnunpack] BOT_TOKEN not set — running in Web UI/API mode.');
    return;
  }
  botState.telegramConnected = true;
  console.log('[vpnunpack] BOT_TOKEN detected — starting Telegram long polling.');

  tgCall(token, 'getMe', {})
    .then((me) => {
      if (me?.ok && me.result) {
        botState.botUsername = me.result.username || null;
        botState.botFirstName = me.result.first_name || null;
      }
    })
    .catch(() => {});

  let offset = 0;
  let stopped = false;
  let lastErrorLog = '';

  const poll = async () => {
    if (stopped) return;
    let delayMs = 200;
    try {
      const resp = await tgCall(token, 'getUpdates', {
        offset,
        timeout: 25,
        allowed_updates: ['message', 'callback_query'],
      });
      if (resp?.ok && Array.isArray(resp.result)) {
        lastErrorLog = '';
        for (const upd of resp.result) {
          offset = Math.max(offset, upd.update_id + 1);
          handleUpdate(token, upd).catch((err) => {
            console.error('[telegram] update error:', err);
          });
        }
      } else {
        const code = Number(resp?.error_code || 0);
        const desc = String(resp?.description || 'unknown error');
        const msg = `${code}: ${desc}`;
        if (msg !== lastErrorLog) {
          console.warn('[telegram] getUpdates failed:', msg);
          lastErrorLog = msg;
        }
        if (code === 401 || code === 404) {
          console.warn('[telegram] invalid BOT_TOKEN — stopping Telegram polling.');
          botState.telegramConnected = false;
          stopped = true;
          return;
        }
        delayMs = 5000;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg !== lastErrorLog) {
        console.warn('[telegram] polling warning:', msg);
        lastErrorLog = msg;
      }
      delayMs = 5000;
    }
    setTimeout(poll, delayMs);
  };
  poll();
}
