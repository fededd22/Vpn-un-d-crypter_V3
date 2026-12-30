# 🔓 بوت فك تشفير إعدادات VPN (Node.js + TypeScript)

بوت تيليجرام + واجهة تحكم ويب بيفكّ ملفات إعدادات أشهر تطبيقات الأنفاق، ويطلّعلك السيرفر واليوزر والباسورد والبايلود وروابط Xray/البروتوكولات جاهزة.

## الصيغ المدعومة

| التطبيق | الصيغة | الحالة |
|---|---|---|
| HTTP Injector | `.ehi` / `.ehil` | ✅ فك كامل (بما فيها القفل المتقدّم Argon2id) |
| NPV Tunnel | `.npvt` / `.npvtsub` | ✅ فك تلقائي |
| HTTP Custom | `.hc` | ✅ الحاوية القديمة (build 810) · الحديثة استخراج عام |
| Dark Tunnel | `.dark` / `darktunnel://` | ✅ القفل المشفّر AES-CFB + msgpack |
| SSH Custom | `.ssc` | ✅ الثلاث طبقات |
| HA Tunnel | `.hat` | ✅ فك تلقائي |
| SocksIP | `.sip` | ✅ فك تلقائي |
| NetMod | `.nm` / `nm-xxx://` | ✅ AES-ECB |
| TLS Tunnel | `.tls` | ✅ فك تلقائي |
| WyrHub VPNs | `.wyr` / `.int` / … | ✅ فك تلقائي |
| Renz VPNs | `.7net` / `.xhypher` / `.tcx` / … | ✅ فك تلقائي |
| Sandok VPNs | `.nur` / `.tx` / `.ultra` / … | ✅ فك تلقائي |
| NoobDev VPNs | `.maya` / `.roy` / `.ar` / … | ✅ فك تلقائي |
| Prince VPNs | `.bdnet` / `.apnalite` / `.hxt` / … | ✅ فك تلقائي |
| أي صيغة جديدة | أي امتداد | ✅ اكتشاف تلقائي (Auto Detect) |
| أي ملف/نص آخر | نص/قائمة | ✅ استخراج عام (SSH · روابط · socks/ip:port · payload) |

## الاكتشاف التلقائي (Auto Detect)

المحرّك الجديد (`src/vpnunpack/auto.ts`) مش مربوط بقائمة صيغ ثابتة: بيدخل على الملف ويجرّب
شجرة محدودة من التحويلات العكوسة — ترميزات (base64 / hex / base32 / URL) وضغط
(gzip / deflate / zip) وتشفيرات (XOR / RC4 / AES‑CBC / AES‑ECB / AES‑CFB / XXTEA) بمفاتيح
مشتقّة من أسماء التطبيقات المعروفة — وبعدها يقيس نتيجة كل مرشّح: هل طلعت إعدادات VPN حقيقية
(JSON فيه مفاتيح server/host/port/user/password/payload أو روابط vmess/vless/trojan/ss… أو
بيانات SSH)؟ ويختار النتيجة الأعلى ويرجّعها مع سلسلة الطبقات اللي فكّتها.

يعني أي تطبيق جديد يستخدم نفس عائلة الخوارزميات (ترميز + ضغط + قفل بمفتاح مشتق من اسمه)
بينفكّ لوحده بدون ما تضيف كود خاص بيه. لو نسخة جديدة غيّرت المفتاح الأصلي، الباقي بيلجأ
للاستخراج العام (سيرفرات/روابط/payload).

## التشغيل

```bash
npm ci
PORT=3000 ADMIN_PASSCODE=... BOT_TOKEN=123456:ABC-DEF npm run dev
```

أو نسخة الإنتاج:

```bash
npm run build
npm start
```

## متغيّرات البيئة

| المتغيّر | المعنى | الافتراضي |
|---|---|---|
| `BOT_TOKEN` | توكن البوت (اختياري) | — |
| `ADMIN_IDS` | آيدي الأدمن | فاضي |
| `ADMIN_PASSCODE` | كلمة مرور لوحة التحكم | — |
| `CHANNEL_URL` | رابط قناة يظهر في القائمة | — |
| `MAX_FILE_MB` | أقصى حجم ملف | 8 |
| `RATE_LIMIT_FILES` | عدد الملفات المسموح بها لكل مستخدم | 12 |
| `RATE_LIMIT_WINDOW` | النافذة الزمنية بالثواني | 300 |
| `PORT` | بورت الواجهة | 3000 |

## طريقة الاستخدام

- ابعت الملف مباشرة للبوت (`.ehi` `.ehil` `.hc` `.ssc` `.nm` `.dark` `.npvt` `.hat` `.sip` `.tls` `.wyr` `.7net` `.nur` `.maya` `.bdnet` أو أي ملف)
- أو الصق الرابط المشفّر (`nm-trojan://…` / `darktunnel://…` / `ssc://…`)
- البوت يرد عليك بالملخّص + ملف JSON كامل

## اختبار التحقّق الذاتي

```bash
npm run selftest
```

بيبني ملفات مشفّرة بنفس الخوارزميات (بما فيها صيغ المجتمع الخمسة الجديدة) ويتأكد إن المحرّك بيفكّها صح. لازم يطلع كله ✅.

## هيكل المشروع

```
project/
├── server.ts                  ← خادم الويب (Express) + واجهة التحكم
├── public/index.html          ← الواجهة
├── src/telegramBot.ts         ← بوت تيليجرام
├── src/selftest.ts            ← اختبارات تحقّق
└── src/vpnunpack/
    ├── engine.ts              ← اكتشاف الصيغة والتوجيه
    ├── auto.ts                ← محرّك الاكتشاف/الفك التلقائي
    ├── community.ts           ← صيغ المجتمع (npvt · hat · sip · tls · wyrhub · renz · sandok · noobdev · prince)
    ├── ehil.ts                ← HTTP Injector Lock
    ├── cryptoUtils.ts         ← AES · ChaCha20 · XChaCha20 · Poly1305 · XXTEA
    ├── ehi.ts                 ← HTTP Injector
    ├── hc.ts                  ← HTTP Custom
    ├── ssc.ts                 ← SSH Custom
    ├── netmod.ts              ← NetMod
    ├── dark.ts                ← Dark Tunnel (+ msgpack)
    ├── finalize.ts            ← تجهيز المخرجات وروابط البروتوكولات
    ├── generic.ts             ← استخراج عام
    └── report.ts              ← صياغة الملخّص العربي (HTML / نص)
```

## ملاحظات مهمّة

- الخوارزميات مأخوذة من تحليل ثنائيات التطبيقات (ثوابت المفاتيح، ترتيب الطبقات، تفاصيل الحقول).
- بعض النسخ الحديثة من HTTP Custom (v4/v5/n19) بتستخدم مفاتيح أصليّة داخل مكتبة التطبيق نفسها — البوت بيعمل استخراج عام منها (سيرفرات/روابط/payload) وبقولك إنها نسخة حديثة.
- الملفات مش بتتخزّن على السيرفر بعد الفك.
- استخدمه على إعداداتك أنت، ومسؤوليتك الكاملة عن أي استخدام.
