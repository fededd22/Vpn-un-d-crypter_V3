import 'dotenv/config';
import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, buildSummary, toPlain, toTelegramHtml } from './src/vpnunpack/index.js';
import { runSelfTests } from './src/selftest.js';
import {
  ADMIN_IDS,
  BOT_LIMITS,
  CHANNEL_URL,
  addAllowedUser,
  botState,
  broadcastToUsers,
  getAllowedUsers,
  getKnownUsers,
  removeAllowedUser,
  setBotMode,
  startTelegramBotIfConfigured,
} from './src/telegramBot.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
// When compiled to dist/server.js, resolve public/ from project root
const ROOT_DIR = path.basename(__dirname) === 'dist' ? path.resolve(__dirname, '..') : __dirname;

const MAX_FILE_MB = BOT_LIMITS.maxFileMb;
const MAX_FILE_BYTES = MAX_FILE_MB * 1024 * 1024;
const MAX_JSON_MB = Math.max(16, Math.ceil(MAX_FILE_MB * 1.5));
const PORT = parseInt(process.env.PORT || '3000', 10) || 3000;
const HOST = '0.0.0.0';

const ENV_ADMIN_PASSCODE = (process.env.ADMIN_PASSCODE || '').trim();
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 10;

// In-memory admin credential hash (only used when ADMIN_PASSCODE env var is unset)
let claimedAdminHash: { salt: string; hash: string } | null = null;
const adminSessions = new Map<string, { createdAt: number; expiresAt: number }>();
const loginAttempts = new Map<string, number[]>();
const analyzeRateMap = new Map<string, number[]>();

function hashPasscode(passcode: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function safeEqualStrings(a: string, b: string): boolean {
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function verifyAdminPasscode(passcode: string): boolean {
  if (!passcode) return false;
  if (ENV_ADMIN_PASSCODE) {
    return safeEqualStrings(passcode, ENV_ADMIN_PASSCODE);
  }
  if (!claimedAdminHash) return false;
  const candidate = hashPasscode(passcode, claimedAdminHash.salt);
  const a = Buffer.from(candidate.hash, 'hex');
  const b = Buffer.from(claimedAdminHash.hash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function extractBearerToken(req: express.Request): string | null {
  const auth = req.headers.authorization;
  if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return token || null;
}

function isAdminAuthenticated(req: express.Request): boolean {
  const token = extractBearerToken(req);
  if (!token) return false;
  const session = adminSessions.get(token);
  if (!session) return false;
  if (Date.now() > session.expiresAt) {
    adminSessions.delete(token);
    return false;
  }
  return true;
}

function issueAdminToken(): string {
  const now = Date.now();
  for (const [k, v] of adminSessions.entries()) {
    if (now > v.expiresAt) adminSessions.delete(k);
  }
  const token = crypto.randomBytes(32).toString('base64url');
  adminSessions.set(token, { createdAt: now, expiresAt: now + SESSION_TTL_MS });
  return token;
}

function requireAdmin(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  if (!isAdminAuthenticated(req)) {
    res.status(401).json({ error: 'هذا الإجراء متاح فقط للأدمن بعد تسجيل الدخول.' });
    return;
  }
  next();
}

function checkLoginRateLimit(ip: string): boolean {
  const now = Date.now();
  const bucket = (loginAttempts.get(ip) || []).filter((t) => now - t <= LOGIN_WINDOW_MS);
  if (bucket.length >= MAX_LOGIN_ATTEMPTS) {
    loginAttempts.set(ip, bucket);
    return false;
  }
  bucket.push(now);
  loginAttempts.set(ip, bucket);
  return true;
}

function checkAnalyzeRateLimit(ip: string): boolean {
  const now = Date.now() / 1000;
  const bucket = (analyzeRateMap.get(ip) || []).filter((t) => now - t <= BOT_LIMITS.rateLimitWindow);
  if (bucket.length >= BOT_LIMITS.rateLimitFiles * 2) {
    analyzeRateMap.set(ip, bucket);
    return false;
  }
  bucket.push(now);
  analyzeRateMap.set(ip, bucket);
  return true;
}

function enforceBotAccess(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  const admin = isAdminAuthenticated(req);
  if (!admin && botState.mode === 'private') {
    res.status(403).json({
      error: 'البوت خاص حالياً — الاستخدام مقفول لغير الأدمن والمصرّح لهم.',
      locked: true,
      mode: 'private',
    });
    return;
  }
  if (!admin && !checkAnalyzeRateLimit(req.ip || 'unknown')) {
    res.status(429).json({
      error: 'تجاوزت الحد المؤقت للطلبات. انتظر قليلاً ثم أعد المحاولة.',
    });
    return;
  }
  next();
}

function buildAdminSnapshot() {
  return {
    mode: botState.mode,
    modeUpdatedAt: botState.modeUpdatedAt,
    allowed: getAllowedUsers(),
    knownUsers: getKnownUsers(),
    envAdminsCount: ADMIN_IDS.size,
    envPasscodeConfigured: Boolean(ENV_ADMIN_PASSCODE),
    telegramConnected: botState.telegramConnected,
    botUsername: botState.botUsername,
    botFirstName: botState.botFirstName,
    channelUrl: CHANNEL_URL,
    maxFileMb: MAX_FILE_MB,
    rateLimitFiles: BOT_LIMITS.rateLimitFiles,
    rateLimitWindow: BOT_LIMITS.rateLimitWindow,
    stats: {
      files: botState.stats.files,
      texts: botState.stats.texts,
      fails: botState.stats.fails,
      users: botState.users.size,
    },
  };
}

const app = express();
app.set('trust proxy', 1);
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(express.json({ limit: `${MAX_JSON_MB}mb` }));
app.use(express.urlencoded({ extended: true, limit: `${MAX_JSON_MB}mb` }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_BYTES },
});

function decodeMultipartFilename(rawName: string): string {
  const name = rawName || 'file.bin';
  if (/[^\x00-\x7f]/.test(name)) {
    const hasHighLatin1 = [...name].every((ch) => ch.charCodeAt(0) <= 0xff);
    if (hasHighLatin1) {
      const utf8 = Buffer.from(name, 'latin1').toString('utf8');
      if (!utf8.includes('\uFFFD')) return utf8;
    }
  }
  return name;
}

function handleFileAnalysis(buffer: Buffer, filename: string, res: express.Response): void {
  try {
    const payload = formatAnalysisResponse(buffer, filename);
    botState.stats.files += 1;
    if (!payload.analysis.ok) {
      const firstErr = payload.analysis.attempts?.[0];
      console.warn(
        'File decrypt fallback:',
        JSON.stringify({
          filename,
          bytes: buffer.length,
          headHex: buffer.subarray(0, 16).toString('hex'),
          format: payload.analysis.format,
          firstError: firstErr ? `${firstErr.format}: ${firstErr.error}` : null,
        })
      );
      if (!Object.values(payload.analysis.findings).some((v) => v.length > 0)) {
        botState.stats.fails += 1;
      }
    }
    res.json(payload);
  } catch (err: any) {
    botState.stats.fails += 1;
    console.error('File analysis error:', filename, err?.message || err);
    res.status(500).json({ error: err?.message || 'حدث خطأ أثناء تحليل الملف.' });
  }
}

function formatAnalysisResponse(buffer: Buffer, filename: string) {
  const analysis = analyze(buffer, filename);
  const summary = buildSummary(analysis);
  const html = toTelegramHtml(analysis, summary);
  const plain = toPlain(analysis, summary);
  const baseName = path.parse(filename || 'config').name || 'config';
  return {
    filename: filename || 'text-input',
    baseName,
    analysis,
    summary,
    html,
    plain,
  };
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    maxFileMb: MAX_FILE_MB,
    channelUrl: CHANNEL_URL,
    telegramConfigured: botState.telegramConnected,
    botUsername: botState.botUsername,
    botFirstName: botState.botFirstName,
    mode: botState.mode,
    allowedCount: botState.allowed.size,
    stats: {
      files: botState.stats.files,
      texts: botState.stats.texts,
      fails: botState.stats.fails,
      users: botState.users.size,
    },
  });
});

// Admin authentication & setup
app.get('/api/admin/status', (req, res) => {
  const configured = Boolean(ENV_ADMIN_PASSCODE || claimedAdminHash);
  const authenticated = isAdminAuthenticated(req);
  res.json({
    configured,
    needsSetup: !configured,
    envPasscodeConfigured: Boolean(ENV_ADMIN_PASSCODE),
    authenticated,
    mode: botState.mode,
    telegramConnected: botState.telegramConnected,
    botUsername: botState.botUsername,
    botFirstName: botState.botFirstName,
    envAdminsCount: ADMIN_IDS.size,
    ...(authenticated ? { state: buildAdminSnapshot() } : {}),
  });
});

app.post('/api/admin/setup', (req, res) => {
  if (ENV_ADMIN_PASSCODE || claimedAdminHash) {
    res.status(409).json({ error: 'تم تعيين كلمة مرور الأدمن مسبقاً.' });
    return;
  }
  const passcode = String(req.body?.passcode || '').trim();
  if (passcode.length < 6 || passcode.length > 128) {
    res.status(400).json({ error: 'يجب أن تتكون كلمة مرور الأدمن من 6 أحرف على الأقل.' });
    return;
  }
  claimedAdminHash = hashPasscode(passcode);
  const token = issueAdminToken();
  res.status(201).json({
    ok: true,
    token,
    state: buildAdminSnapshot(),
  });
});

app.post('/api/admin/login', (req, res) => {
  if (!ENV_ADMIN_PASSCODE && !claimedAdminHash) {
    res.status(409).json({ error: 'لم يتم إعداد كلمة مرور الأدمن بعد.', needsSetup: true });
    return;
  }
  const ip = req.ip || 'unknown';
  if (!checkLoginRateLimit(ip)) {
    res.status(429).json({ error: 'محاولات دخول كثيرة. انتظر 15 دقيقة ثم أعد المحاولة.' });
    return;
  }
  const passcode = String(req.body?.passcode || '');
  if (!verifyAdminPasscode(passcode)) {
    res.status(401).json({ error: 'كلمة مرور الأدمن غير صحيحة.' });
    return;
  }
  loginAttempts.delete(ip);
  const token = issueAdminToken();
  res.json({
    ok: true,
    token,
    state: buildAdminSnapshot(),
  });
});

app.post('/api/admin/logout', (req, res) => {
  const token = extractBearerToken(req);
  if (token) adminSessions.delete(token);
  res.json({ ok: true });
});

app.get('/api/admin/state', requireAdmin, (_req, res) => {
  res.json(buildAdminSnapshot());
});

app.post('/api/admin/mode', requireAdmin, (req, res) => {
  const mode = String(req.body?.mode || '').trim();
  if (mode !== 'public' && mode !== 'private') {
    res.status(400).json({ error: 'الوضع غير صالح. اختر public أو private.' });
    return;
  }
  setBotMode(mode);
  res.json({
    ok: true,
    mode: botState.mode,
    state: buildAdminSnapshot(),
  });
});

app.post('/api/admin/allowed', requireAdmin, (req, res) => {
  const raw = String(req.body?.userId ?? '').trim();
  if (!/^\d{1,20}$/.test(raw)) {
    res.status(400).json({ error: 'أدخل آيدي تيليجرام رقمي صحيح.' });
    return;
  }
  const userId = Number(raw);
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    res.status(400).json({ error: 'الآيدي خارج النطاق المسموح.' });
    return;
  }
  addAllowedUser(userId);
  res.json({
    ok: true,
    userId,
    allowed: getAllowedUsers(),
    state: buildAdminSnapshot(),
  });
});

app.delete('/api/admin/allowed/:userId', requireAdmin, (req, res) => {
  const raw = String(req.params.userId || '').trim();
  if (!/^\d{1,20}$/.test(raw)) {
    res.status(400).json({ error: 'آيدي غير صالح.' });
    return;
  }
  const userId = Number(raw);
  removeAllowedUser(userId);
  res.json({
    ok: true,
    userId,
    allowed: getAllowedUsers(),
    state: buildAdminSnapshot(),
  });
});

app.post('/api/admin/broadcast', requireAdmin, async (req, res) => {
  const message = String(req.body?.message || '').trim();
  if (!message) {
    res.status(400).json({ error: 'اكتب نص الرسالة الجماعية أولاً.' });
    return;
  }
  if (message.length > 4000) {
    res.status(400).json({ error: 'الرسالة طويلة جداً (الحد الأقصى 4000 حرف).' });
    return;
  }
  const result = await broadcastToUsers(message);
  res.json({
    ok: true,
    ...result,
    state: buildAdminSnapshot(),
  });
});

// Config analysis endpoints (enforce private mode for non-admin callers)
app.post('/api/analyze/file-json', enforceBotAccess, (req, res) => {
  const filename = String(req.body?.filename || 'file.bin').trim() || 'file.bin';
  let rawB64 = typeof req.body?.contentBase64 === 'string' ? req.body.contentBase64 : '';
  const dataUrlIdx = rawB64.indexOf('base64,');
  if (rawB64.startsWith('data:') && dataUrlIdx !== -1) {
    rawB64 = rawB64.slice(dataUrlIdx + 7);
  }
  const cleanB64 = rawB64.replace(/\s+/g, '');
  if (!cleanB64) {
    res.status(400).json({ error: 'لم يتم إرفاق أي ملف.' });
    return;
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleanB64) || cleanB64.length % 4 === 1) {
    res.status(400).json({ error: 'بيانات الملف المرسلة غير صالحة.' });
    return;
  }
  let buffer: Buffer;
  try {
    buffer = Buffer.from(cleanB64, 'base64');
  } catch {
    res.status(400).json({ error: 'تعذّر قراءة بيانات الملف.' });
    return;
  }
  if (!buffer.length) {
    res.status(400).json({ error: 'الملف المرسل فارغ.' });
    return;
  }
  if (buffer.length > MAX_FILE_BYTES) {
    res.status(413).json({ error: `الملف أكبر من ${MAX_FILE_MB} ميجا.` });
    return;
  }
  handleFileAnalysis(buffer, filename, res);
});

app.post('/api/analyze/file', enforceBotAccess, upload.single('file'), (req, res) => {
  if (!req.file) {
    res.status(400).json({ error: 'لم يتم إرفاق أي ملف.' });
    return;
  }
  const filename = decodeMultipartFilename(req.file.originalname || 'file.bin');
  handleFileAnalysis(req.file.buffer, filename, res);
});

app.post('/api/analyze/text', enforceBotAccess, (req, res) => {
  const text = String(req.body?.text || '').trim();
  const filename = String(req.body?.filename || '').trim();
  if (!text) {
    res.status(400).json({ error: 'الرجاء لصق رابط أو نص مشفّر أولاً.' });
    return;
  }
  try {
    const payload = formatAnalysisResponse(Buffer.from(text, 'utf8'), filename);
    botState.stats.texts += 1;
    if (!payload.analysis.ok && !Object.values(payload.analysis.findings).some((v) => v.length > 0)) {
      botState.stats.fails += 1;
    }
    res.json(payload);
  } catch (err: any) {
    botState.stats.fails += 1;
    res.status(500).json({ error: err?.message || 'حدث خطأ أثناء تحليل النص.' });
  }
});

app.get('/api/selftest', (_req, res) => {
  try {
    const result = runSelfTests();
    res.json(result);
  } catch (err: any) {
    res.status(500).json({ ok: false, checks: [{ label: 'selftest', ok: false, detail: String(err) }] });
  }
});

app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'مسار API غير موجود.' });
});

// Serve static frontend
app.use(express.static(path.join(ROOT_DIR, 'public')));

app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err?.type === 'entity.parse.failed' || (err instanceof SyntaxError && (err as { status?: number }).status === 400)) {
    res.status(400).json({ error: 'صيغة JSON غير صالحة في الطلب.' });
    return;
  }
  if (err?.type === 'entity.too.large' || err?.status === 413 || err?.code === 'LIMIT_FILE_SIZE') {
    res.status(413).json({ error: `الملف أكبر من ${MAX_FILE_MB} ميجا.` });
    return;
  }
  console.error('Unhandled server error:', err?.message || err);
  res.status(500).json({ error: err?.message || 'Internal Server Error' });
});

app.listen(PORT, HOST, () => {
  console.log(`VPN Config Unpacker server listening on http://${HOST}:${PORT}`);
  startTelegramBotIfConfigured();
});
