const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const tls = require("node:tls");

const ROOT_DIR = __dirname;
const IS_VERCEL = Boolean(process.env.VERCEL);

// Load optional .env file safely (does not overwrite existing environment variables)
function loadEnvFile() {
  const envPath = path.join(ROOT_DIR, ".env");
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const eq = trimmed.indexOf("=");
      if (eq <= 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (!(key in process.env)) {
        process.env[key] = val;
      }
    }
  } catch {
    // Ignore malformed .env read errors
  }
}
loadEnvFile();

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");

// Optional Upstash / Vercel KV REST configuration for persistent serverless storage
const KV_URL = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
const KV_TOKEN = (process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
const HAS_KV = Boolean(KV_URL && KV_TOKEN);

// On serverless hosts without KV, project root is read-only; use os.tmpdir() safely
const DATA_DIR = IS_VERCEL ? path.join(os.tmpdir(), "vivaha-data") : path.join(ROOT_DIR, "data");
const INQUIRIES_FILE = path.join(DATA_DIR, "inquiries.json");
const SETTINGS_FILE = path.join(DATA_DIR, "settings.json");

const PERSISTENCE_MODE = HAS_KV ? "kv" : (IS_VERCEL ? "ephemeral" : "file");

let memoryInquiries = [];
let memorySettings = null;

function ensureDataStore() {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (!fs.existsSync(INQUIRIES_FILE)) {
      fs.writeFileSync(INQUIRIES_FILE, "[]", "utf8");
    }
    return true;
  } catch {
    return false;
  }
}
if (!HAS_KV) ensureDataStore();

// Admin credentials & session secret
const INITIAL_ADMIN_PASSCODE = process.env.VIVAHA_ADMIN_PASS || "Vivaha@2026";
const SESSION_SECRET =
  process.env.VIVAHA_SESSION_SECRET ||
  crypto.createHash("sha256").update(`vivaha-session:${INITIAL_ADMIN_PASSCODE}:${ROOT_DIR}`).digest("hex");

function hashPasscode(passcode) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(passcode, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

function verifyPasscode(passcode, storedHash) {
  if (!passcode || typeof passcode !== "string" || !storedHash || typeof storedHash !== "string") {
    return false;
  }
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, hashHex] = parts;
  try {
    const candidate = crypto.scryptSync(passcode, salt, 64);
    const expected = Buffer.from(hashHex, "hex");
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  } catch {
    return false;
  }
}

const ALLOWED_COLLECTIONS = new Set([
  "Complete Wedding (All Rasams)",
  "Haldi & Mehendi",
  "Sangeet & Baraat",
  "Pheras & Reception"
]);

const ALLOWED_STATUSES = new Set(["new", "contacted", "booked", "archived"]);
const ALLOWED_CHANNELS = new Set(["both", "gmail", "whatsapp", "none"]);

const STATIC_FILES = new Map([
  ["/", "index.html"],
  ["/index.html", "index.html"],
  ["/admin", "admin.html"],
  ["/admin.html", "admin.html"],
  ["/assets/app.js", "assets/app.js"],
  ["/assets/admin.js", "assets/admin.js"],
  ["/app.js", "assets/app.js"],
  ["/admin.js", "assets/admin.js"]
]);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".webp": "image/webp"
};

// Rate limiter
const rateBuckets = new Map();
function checkRateLimit(key, maxRequests, windowMs) {
  const now = Date.now();
  if (rateBuckets.size > 10000) {
    for (const [k, list] of rateBuckets.entries()) {
      if (list.every((t) => now - t >= windowMs)) rateBuckets.delete(k);
    }
  }
  const timestamps = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  if (timestamps.length >= maxRequests) {
    const retryAfterSec = Math.max(1, Math.ceil((timestamps[0] + windowMs - now) / 1000));
    return { allowed: false, retryAfterSec };
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return { allowed: true, retryAfterSec: 0 };
}

if (!IS_VERCEL) {
  setInterval(() => {
    const now = Date.now();
    for (const [key, list] of rateBuckets.entries()) {
      const fresh = list.filter((t) => now - t < 15 * 60 * 1000);
      if (fresh.length === 0) rateBuckets.delete(key);
      else rateBuckets.set(key, fresh);
    }
  }, 5 * 60 * 1000).unref();
}

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

function isHttps(req) {
  return Boolean(req.socket?.encrypted || req.headers["x-forwarded-proto"] === "https");
}

function cookieFlags(req, maxAgeSec) {
  const secure = isHttps(req) ? "; Secure" : "";
  return `HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}${secure}`;
}

function isAllowedCorsOrigin(origin) {
  if (!origin) return false;
  if (!IS_VERCEL && origin === "null") return true;
  return /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin);
}

function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (origin && isAllowedCorsOrigin(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    if (origin !== "null") {
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token");
  }
}

function setSecurityHeaders(req, res, isHtml = false) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
  setCorsHeaders(req, res);
  if (isHttps(req)) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  if (isHtml) {
    const connectSrc = IS_VERCEL
      ? "connect-src 'self'"
      : "connect-src 'self' http://127.0.0.1:3000 http://localhost:3000";
    res.setHeader(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        connectSrc,
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
        "object-src 'none'"
      ].join("; ")
    );
  }
}

function sendJson(req, res, status, payload, extraHeaders = {}) {
  setSecurityHeaders(req, res, false);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  for (const pair of header.split(";")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const rawVal = pair.slice(idx + 1).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(rawVal);
    } catch {
      // Ignore malformed percent-encoding
    }
  }
  return out;
}

function signValue(value) {
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
  return `${value}.${sig}`;
}

function verifySignedValue(token) {
  if (!token || typeof token !== "string") return null;
  const dot = token.lastIndexOf(".");
  if (dot <= 0) return null;
  const value = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return value;
}

function verifySameOrigin(req) {
  const fetchSite = req.headers["sec-fetch-site"];
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "same-site" && fetchSite !== "none") {
    return false;
  }
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  const origin = req.headers.origin;
  if (origin && host) {
    if (!IS_VERCEL && origin === "null") return true;
    try {
      const originHost = new URL(origin).host;
      if (originHost === host) return true;
      if (isAllowedCorsOrigin(origin)) return true;
      return false;
    } catch {
      return false;
    }
  }
  return true;
}

function verifyCsrf(req) {
  if (!verifySameOrigin(req)) return false;
  const headerToken = req.headers["x-csrf-token"];
  if (!headerToken || typeof headerToken !== "string") return false;

  const verifiedHeaderVal = verifySignedValue(headerToken);
  if (!verifiedHeaderVal) return false;

  const cookies = parseCookies(req);
  if (cookies.vivaha_csrf) {
    const cookieVal = verifySignedValue(cookies.vivaha_csrf);
    if (!cookieVal) return false;
    const a = Buffer.from(cookieVal);
    const b = Buffer.from(verifiedHeaderVal);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  const origin = req.headers.origin || "";
  return (!IS_VERCEL && origin === "null") || isAllowedCorsOrigin(origin);
}

function isAdminAuthenticated(req) {
  const cookies = parseCookies(req);
  const raw = verifySignedValue(cookies.vivaha_admin);
  if (!raw) return false;
  try {
    const data = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    return Boolean(data && data.role === "admin" && typeof data.exp === "number" && data.exp > Date.now());
  } catch {
    return false;
  }
}

function readJsonBody(req, maxBytes = 16384) {
  return new Promise((resolve, reject) => {
    const contentType = req.headers["content-type"] || "";
    if (!contentType.toLowerCase().includes("application/json")) {
      return reject(Object.assign(new Error("Content-Type must be application/json"), { status: 415 }));
    }
    if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
      return resolve(req.body);
    }
    const contentLength = Number(req.headers["content-length"]);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      return reject(Object.assign(new Error("Payload too large"), { status: 413 }));
    }
    let size = 0;
    let settled = false;
    const chunks = [];
    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        reject(Object.assign(new Error("Payload too large"), { status: 413 }));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        const parsed = JSON.parse(text || "{}");
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return reject(Object.assign(new Error("JSON body must be an object"), { status: 400 }));
        }
        resolve(parsed);
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { status: 400 }));
      }
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      reject(Object.assign(new Error("Request error"), { status: 400 }));
    });
  });
}

function cleanText(val, maxLen) {
  if (typeof val !== "string") return "";
  return val
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function cleanDigits(val, maxLen = 15) {
  if (typeof val !== "string") return "";
  return val.replace(/\D/g, "").slice(0, maxLen);
}

function isValidEmail(val) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val);
}

function isValidPhone(val) {
  const digitsOnly = val.replace(/\D/g, "");
  return /^[+\d\s()-]{7,25}$/.test(val) && digitsOnly.length >= 7 && digitsOnly.length <= 15;
}

// KV / Upstash REST helpers
async function kvCommand(args) {
  const res = await fetch(KV_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${KV_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(args),
    signal: AbortSignal.timeout(6000)
  });
  if (!res.ok) throw new Error(`KV HTTP ${res.status}`);
  const data = await res.json();
  return data.result;
}

async function readInquiries() {
  if (HAS_KV) {
    try {
      const raw = await kvCommand(["GET", "vivaha:inquiries"]);
      if (!raw) return memoryInquiries;
      const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
      memoryInquiries = Array.isArray(parsed) ? parsed : [];
      return memoryInquiries;
    } catch {
      return memoryInquiries;
    }
  }
  if (!ensureDataStore()) return memoryInquiries;
  try {
    const raw = fs.readFileSync(INQUIRIES_FILE, "utf8");
    const parsed = JSON.parse(raw);
    memoryInquiries = Array.isArray(parsed) ? parsed : [];
    return memoryInquiries;
  } catch {
    return memoryInquiries;
  }
}

async function writeInquiries(list) {
  memoryInquiries = list;
  if (HAS_KV) {
    try {
      await kvCommand(["SET", "vivaha:inquiries", JSON.stringify(list)]);
      return;
    } catch {
      // Fallback remains in memoryInquiries
    }
  }
  if (!ensureDataStore()) return;
  try {
    const tmpFile = `${INQUIRIES_FILE}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(list, null, 2), "utf8");
    fs.renameSync(tmpFile, INQUIRIES_FILE);
  } catch {
    // Fallback remains in memoryInquiries
  }
}

function buildDefaultSettings() {
  return {
    brandName: cleanText(process.env.BRAND_NAME || "Vivaha Atelier", 80) || "Vivaha Atelier",
    whatsappNumber: cleanDigits(process.env.OWNER_WHATSAPP || "", 15),
    contactEmail: cleanText(process.env.OWNER_EMAIL || process.env.GMAIL_USER || "", 120),
    defaultNotifyChannel: "both",
    gmailUser: cleanText(process.env.GMAIL_USER || "", 120),
    gmailAppPassword: (process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, ""),
    notifyEmail: cleanText(process.env.NOTIFY_EMAIL || process.env.GMAIL_USER || process.env.OWNER_EMAIL || "", 120),
    whatsappPhoneNumberId: cleanText(process.env.WHATSAPP_PHONE_NUMBER_ID || "", 64),
    whatsappAccessToken: cleanText(process.env.WHATSAPP_ACCESS_TOKEN || "", 512),
    whatsappToNumber: cleanDigits(process.env.WHATSAPP_TO_NUMBER || process.env.OWNER_WHATSAPP || "", 15),
    adminPassHash: hashPasscode(INITIAL_ADMIN_PASSCODE),
    updatedAt: new Date().toISOString()
  };
}

function normalizeSettings(raw) {
  const base = buildDefaultSettings();
  if (!raw || typeof raw !== "object") return base;
  return {
    brandName: cleanText(raw.brandName, 80) || base.brandName,
    whatsappNumber: typeof raw.whatsappNumber === "string" ? cleanDigits(raw.whatsappNumber, 15) : base.whatsappNumber,
    contactEmail: typeof raw.contactEmail === "string" ? cleanText(raw.contactEmail, 120) : base.contactEmail,
    defaultNotifyChannel: ALLOWED_CHANNELS.has(raw.defaultNotifyChannel) ? raw.defaultNotifyChannel : base.defaultNotifyChannel,
    gmailUser: typeof raw.gmailUser === "string" ? cleanText(raw.gmailUser, 120) : base.gmailUser,
    gmailAppPassword: typeof raw.gmailAppPassword === "string" ? raw.gmailAppPassword.replace(/\s+/g, "") : base.gmailAppPassword,
    notifyEmail: typeof raw.notifyEmail === "string" ? cleanText(raw.notifyEmail, 120) : base.notifyEmail,
    whatsappPhoneNumberId: typeof raw.whatsappPhoneNumberId === "string" ? cleanText(raw.whatsappPhoneNumberId, 64) : base.whatsappPhoneNumberId,
    whatsappAccessToken: typeof raw.whatsappAccessToken === "string" ? cleanText(raw.whatsappAccessToken, 512) : base.whatsappAccessToken,
    whatsappToNumber: typeof raw.whatsappToNumber === "string" ? cleanDigits(raw.whatsappToNumber, 15) : base.whatsappToNumber,
    adminPassHash: typeof raw.adminPassHash === "string" && raw.adminPassHash.startsWith("scrypt:") ? raw.adminPassHash : base.adminPassHash,
    updatedAt: raw.updatedAt || base.updatedAt
  };
}

async function readSettings() {
  if (HAS_KV) {
    try {
      const raw = await kvCommand(["GET", "vivaha:settings"]);
      if (raw) {
        const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        memorySettings = normalizeSettings(parsed);
        return memorySettings;
      }
    } catch {
      if (memorySettings) return memorySettings;
    }
  } else if (ensureDataStore() && fs.existsSync(SETTINGS_FILE)) {
    try {
      const raw = fs.readFileSync(SETTINGS_FILE, "utf8");
      memorySettings = normalizeSettings(JSON.parse(raw));
      return memorySettings;
    } catch {
      if (memorySettings) return memorySettings;
    }
  }

  if (!memorySettings) {
    memorySettings = buildDefaultSettings();
    await writeSettings(memorySettings);
  }
  return memorySettings;
}

async function writeSettings(settings) {
  const normalized = normalizeSettings(settings);
  memorySettings = normalized;
  if (HAS_KV) {
    try {
      await kvCommand(["SET", "vivaha:settings", JSON.stringify(normalized)]);
      return;
    } catch {
      // Fallback remains in memorySettings
    }
  }
  if (!ensureDataStore()) return;
  try {
    const tmpFile = `${SETTINGS_FILE}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(normalized, null, 2), "utf8");
    fs.renameSync(tmpFile, SETTINGS_FILE);
  } catch {
    // Fallback remains in memorySettings
  }
}

function maskSecret(val) {
  if (!val) return "";
  if (val.length <= 4) return "••••";
  return `••••••••${val.slice(-4)}`;
}

function sanitizeSettingsForAdmin(s) {
  return {
    brandName: s.brandName,
    whatsappNumber: s.whatsappNumber,
    contactEmail: s.contactEmail,
    defaultNotifyChannel: s.defaultNotifyChannel,
    gmailUser: s.gmailUser,
    hasGmailAppPassword: Boolean(s.gmailAppPassword),
    gmailAppPasswordMasked: maskSecret(s.gmailAppPassword),
    notifyEmail: s.notifyEmail,
    whatsappPhoneNumberId: s.whatsappPhoneNumberId,
    hasWhatsappAccessToken: Boolean(s.whatsappAccessToken),
    whatsappAccessTokenMasked: maskSecret(s.whatsappAccessToken),
    whatsappToNumber: s.whatsappToNumber,
    persistenceMode: PERSISTENCE_MODE,
    updatedAt: s.updatedAt
  };
}

function safeHeaderVal(str) {
  return String(str || "").replace(/[\r\n]+/g, " ").trim();
}

function sendGmailMessage(settings, { to, subject, bodyLines, replyTo }) {
  const gmailUser = settings.gmailUser;
  const gmailPass = settings.gmailAppPassword;
  const targetTo = to || settings.notifyEmail || gmailUser || settings.contactEmail;

  if (!gmailUser || !gmailPass || !targetTo) {
    return Promise.resolve({ sent: false, reason: "not_configured" });
  }

  return new Promise((resolve) => {
    const socket = tls.connect({ host: "smtp.gmail.com", port: 465, servername: "smtp.gmail.com" });
    socket.setTimeout(9000);

    let step = 0;
    let buffer = "";
    let done = false;

    const finish = (result) => {
      if (done) return;
      done = true;
      try { socket.end(); } catch {}
      resolve(result);
    };

    const mimeMessage = [
      `From: "${safeHeaderVal(settings.brandName)}" <${safeHeaderVal(gmailUser)}>`,
      `To: <${safeHeaderVal(targetTo)}>`,
      ...(replyTo ? [`Reply-To: <${safeHeaderVal(replyTo)}>`] : []),
      `Subject: ${safeHeaderVal(subject)}`,
      `MIME-Version: 1.0`,
      `Content-Type: text/plain; charset=utf-8`,
      ``,
      bodyLines.replace(/^\./gm, ".."),
      `.`
    ].join("\r\n");

    const commands = [
      () => `EHLO vivaha-atelier.local\r\n`,
      () => `AUTH LOGIN\r\n`,
      () => `${Buffer.from(gmailUser).toString("base64")}\r\n`,
      () => `${Buffer.from(gmailPass).toString("base64")}\r\n`,
      () => `MAIL FROM:<${safeHeaderVal(gmailUser)}>\r\n`,
      () => `RCPT TO:<${safeHeaderVal(targetTo)}>\r\n`,
      () => `DATA\r\n`,
      () => `${mimeMessage}\r\n`,
      () => `QUIT\r\n`
    ];

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split("\r\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        if (!line || /^\d{3}-/.test(line)) continue;
        const code = Number(line.slice(0, 3));
        if (code >= 400) {
          if (code === 535) return finish({ sent: false, reason: "auth_failed_535" });
          return finish({ sent: false, reason: `smtp_${code}` });
        }
        if (step < commands.length) {
          socket.write(commands[step]());
          step += 1;
        } else {
          return finish({ sent: true });
        }
      }
    });

    socket.on("timeout", () => finish({ sent: false, reason: "timeout" }));
    socket.on("error", () => finish({ sent: false, reason: "connection_error" }));
    socket.on("close", () => finish({ sent: false, reason: "closed_unexpectedly" }));
  });
}

function sendGmailAlert(record, settings) {
  const subject = `New Wedding Inquiry: ${record.names} (${record.id})`;
  const bodyLines = [
    `${settings.brandName} — New Client Wedding Inquiry`,
    ``,
    `Reference ID: ${record.id}`,
    `Couple Names: ${record.names}`,
    `Phone / WhatsApp: ${record.phone}`,
    `Email: ${record.email || "Not provided"}`,
    `Wedding Month & City: ${record.date}`,
    `Event Focus: ${record.collection}`,
    `Notes: ${record.notes || "None"}`,
    `Submitted: ${record.createdAt}`
  ].join("\r\n");

  return sendGmailMessage(settings, {
    to: settings.notifyEmail || settings.gmailUser || settings.contactEmail,
    subject,
    bodyLines,
    replyTo: record.email
  });
}

async function sendWhatsAppMessage(settings, textBody) {
  const phoneId = settings.whatsappPhoneNumberId;
  const token = settings.whatsappAccessToken;
  const toNum = settings.whatsappToNumber || settings.whatsappNumber;

  if (!phoneId || !token || !toNum) {
    return { sent: false, reason: "not_configured" };
  }

  try {
    const res = await fetch(`https://graph.facebook.com/v20.0/${encodeURIComponent(phoneId)}/messages`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messaging_product: "whatsapp",
        to: toNum,
        type: "text",
        text: { preview_url: false, body: textBody }
      }),
      signal: AbortSignal.timeout(8000)
    });
    if (res.ok) return { sent: true };
    const errJson = await res.json().catch(() => null);
    const detail = errJson?.error?.message ? `: ${errJson.error.message}` : "";
    return { sent: false, reason: `http_${res.status}${detail}`.slice(0, 120) };
  } catch {
    return { sent: false, reason: "network_error" };
  }
}

async function sendWhatsAppAlert(record, settings) {
  const textBody = [
    `*${settings.brandName} — New Inquiry* (${record.id})`,
    `*Couple:* ${record.names}`,
    `*Phone:* ${record.phone}`,
    `*Date & City:* ${record.date}`,
    `*Focus:* ${record.collection}`,
    ...(record.notes ? [`*Notes:* ${record.notes}`] : [])
  ].join("\n");

  return sendWhatsAppMessage(settings, textBody);
}

async function dispatchAlerts(recordId) {
  const [list, settings] = await Promise.all([readInquiries(), readSettings()]);
  const record = list.find((item) => item.id === recordId);
  if (!record) return null;

  const channel = settings.defaultNotifyChannel;
  const shouldGmail = channel === "both" || channel === "gmail";
  const shouldWhatsApp = channel === "both" || channel === "whatsapp";

  const [gmailResult, whatsappResult] = await Promise.all([
    shouldGmail ? sendGmailAlert(record, settings) : Promise.resolve({ sent: false, reason: "disabled" }),
    shouldWhatsApp ? sendWhatsAppAlert(record, settings) : Promise.resolve({ sent: false, reason: "disabled" })
  ]);

  const freshList = await readInquiries();
  const target = freshList.find((item) => item.id === recordId);
  if (target) {
    target.notifications = {
      gmail: gmailResult.sent ? "sent" : gmailResult.reason,
      whatsapp: whatsappResult.sent ? "sent" : whatsappResult.reason
    };
    await writeInquiries(freshList);
    return target;
  }
  return record;
}

function serveStatic(req, res, urlPath) {
  if (urlPath.includes("\\") || urlPath.includes("\0")) {
    setSecurityHeaders(req, res, false);
    res.writeHead(403);
    return res.end("Forbidden");
  }

  let relPath = STATIC_FILES.get(urlPath) || null;

  if (!relPath && /^\/assets\/[a-z0-9_-]+\.(jpg|jpeg|png|webp)$/i.test(urlPath)) {
    relPath = urlPath.slice(1);
  }

  if (!relPath) {
    const isSensitive =
      urlPath.startsWith("/data") ||
      urlPath === "/server.js" ||
      urlPath === "/package.json" ||
      urlPath === "/vercel.json" ||
      urlPath.startsWith("/.env");
    setSecurityHeaders(req, res, false);
    res.writeHead(isSensitive ? 403 : 404);
    return res.end(isSensitive ? "Forbidden" : "Not Found");
  }

  const filePath = path.resolve(ROOT_DIR, relPath);
  if (!filePath.startsWith(ROOT_DIR + path.sep)) {
    setSecurityHeaders(req, res, false);
    res.writeHead(403);
    return res.end("Forbidden");
  }

  fs.stat(filePath, (err, stats) => {
    if (err || !stats.isFile()) {
      setSecurityHeaders(req, res, false);
      res.writeHead(404);
      return res.end("Not Found");
    }

    const ext = path.extname(filePath).toLowerCase();
    const mime = MIME_TYPES[ext];
    if (!mime) {
      setSecurityHeaders(req, res, false);
      res.writeHead(403);
      return res.end("Forbidden");
    }

    setSecurityHeaders(req, res, ext === ".html");
    res.writeHead(200, {
      "Content-Type": mime,
      "Content-Length": stats.size,
      "Cache-Control": ext === ".html" || ext === ".js" ? "no-cache" : "public, max-age=86400"
    });
    if (req.method === "HEAD") {
      return res.end();
    }
    fs.createReadStream(filePath).pipe(res);
  });
}

async function handleRequest(req, res) {
  try {
    let url;
    try {
      url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      return sendJson(req, res, 400, { error: "Malformed request URL" });
    }

    let pathname = url.pathname;
    if (pathname === "/api/index.js") {
      const apiPath = url.searchParams.get("__api_path") || "";
      if (apiPath) {
        pathname = `/api/${apiPath.replace(/^\/+/, "")}`;
      }
    }
    const method = req.method || "GET";
    const ip = getClientIp(req);

    if (method === "OPTIONS" && pathname.startsWith("/api/")) {
      setSecurityHeaders(req, res, false);
      res.writeHead(204);
      return res.end();
    }

    if (method === "GET" && pathname === "/api/health") {
      const settings = await readSettings();
      return sendJson(req, res, 200, {
        ok: true,
        service: "vivaha-atelier",
        persistenceMode: PERSISTENCE_MODE,
        gmailAutoEnabled: Boolean(settings.gmailUser && settings.gmailAppPassword),
        whatsappAutoEnabled: Boolean(settings.whatsappPhoneNumberId && settings.whatsappAccessToken),
        timestamp: new Date().toISOString()
      });
    }

    if (method === "GET" && pathname === "/api/config") {
      const settings = await readSettings();
      return sendJson(req, res, 200, {
        brandName: settings.brandName,
        whatsappNumber: settings.whatsappNumber,
        contactEmail: settings.contactEmail,
        gmailAutoEnabled: Boolean(settings.gmailUser && settings.gmailAppPassword && (settings.defaultNotifyChannel === "both" || settings.defaultNotifyChannel === "gmail")),
        whatsappAutoEnabled: Boolean(settings.whatsappPhoneNumberId && settings.whatsappAccessToken && (settings.defaultNotifyChannel === "both" || settings.defaultNotifyChannel === "whatsapp"))
      });
    }

    if (method === "GET" && pathname === "/api/csrf-token") {
      const rawToken = crypto.randomBytes(24).toString("base64url");
      const signed = signValue(rawToken);
      return sendJson(
        req,
        res,
        200,
        { csrfToken: signed },
        { "Set-Cookie": `vivaha_csrf=${encodeURIComponent(signed)}; ${cookieFlags(req, 7200)}` }
      );
    }

    if (method === "POST" && pathname === "/api/inquiries") {
      const rl = checkRateLimit(`inq:${ip}`, 8, 15 * 60 * 1000);
      if (!rl.allowed) {
        return sendJson(
          req,
          res,
          429,
          { error: "Too many inquiry attempts. Please wait a few minutes before trying again." },
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }

      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Security token expired or invalid. Please refresh and try again." });
      }

      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        return sendJson(req, res, err.status || 400, { error: err.message });
      }

      if (body.website && String(body.website).trim() !== "") {
        return sendJson(req, res, 201, { ok: true, referenceId: "VIVA-000000" });
      }

      const names = cleanText(body.names, 100);
      const phone = cleanText(body.phone, 30);
      const email = cleanText(body.email || "", 120);
      const date = cleanText(body.date, 80);
      const collection = cleanText(body.collection, 60);
      const notes = cleanText(body.notes || "", 1000);

      if (names.length < 2) {
        return sendJson(req, res, 400, { error: "Please enter the bride and groom names." });
      }
      if (!isValidPhone(phone)) {
        return sendJson(req, res, 400, { error: "Please enter a valid phone or WhatsApp number (7-15 digits)." });
      }
      if (email && !isValidEmail(email)) {
        return sendJson(req, res, 400, { error: "Please enter a valid email address." });
      }
      if (date.length < 3) {
        return sendJson(req, res, 400, { error: "Please specify your target wedding month and city." });
      }
      if (!ALLOWED_COLLECTIONS.has(collection)) {
        return sendJson(req, res, 400, { error: "Please select a valid event focus." });
      }

      const settings = await readSettings();
      const referenceId = `VIVA-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      const record = {
        id: referenceId,
        names,
        phone,
        email,
        date,
        collection,
        notes,
        status: "new",
        notifications: {
          gmail: settings.gmailUser && settings.gmailAppPassword ? "pending" : "not_configured",
          whatsapp: settings.whatsappPhoneNumberId && settings.whatsappAccessToken ? "pending" : "not_configured"
        },
        createdAt: new Date().toISOString()
      };

      const list = await readInquiries();
      list.unshift(record);
      await writeInquiries(list);

      if (IS_VERCEL) {
        await dispatchAlerts(referenceId).catch(() => {});
      } else {
        dispatchAlerts(referenceId).catch(() => {});
      }

      return sendJson(req, res, 201, {
        ok: true,
        referenceId,
        message: "Your wedding inquiry has been securely saved."
      });
    }

    if (method === "POST" && pathname === "/api/admin/login") {
      const rl = checkRateLimit(`login:${ip}`, 10, 15 * 60 * 1000);
      if (!rl.allowed) {
        return sendJson(
          req,
          res,
          429,
          { error: "Too many login attempts. Try again later." },
          { "Retry-After": String(rl.retryAfterSec) }
        );
      }
      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Invalid CSRF token. Refresh the page." });
      }

      let body;
      try {
        body = await readJsonBody(req, 4096);
      } catch (err) {
        return sendJson(req, res, err.status || 400, { error: err.message });
      }

      const passcode = typeof body.passcode === "string" ? body.passcode : "";
      if (passcode.length === 0 || passcode.length > 128) {
        return sendJson(req, res, 401, { error: "Incorrect passcode." });
      }

      const settings = await readSettings();
      if (!verifyPasscode(passcode, settings.adminPassHash)) {
        return sendJson(req, res, 401, { error: "Incorrect passcode." });
      }

      const sessionPayload = Buffer.from(
        JSON.stringify({ role: "admin", exp: Date.now() + 4 * 60 * 60 * 1000 })
      ).toString("base64url");
      const signedSession = signValue(sessionPayload);

      return sendJson(
        req,
        res,
        200,
        { ok: true },
        { "Set-Cookie": `vivaha_admin=${encodeURIComponent(signedSession)}; ${cookieFlags(req, 14400)}` }
      );
    }

    if (method === "POST" && pathname === "/api/admin/logout") {
      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      }
      return sendJson(
        req,
        res,
        200,
        { ok: true },
        { "Set-Cookie": `vivaha_admin=; ${cookieFlags(req, 0)}` }
      );
    }

    if (method === "GET" && pathname === "/api/admin/inquiries") {
      if (!isAdminAuthenticated(req)) {
        return sendJson(req, res, 401, { error: "Unauthorized" });
      }
      const inquiries = await readInquiries();
      return sendJson(req, res, 200, { inquiries, persistenceMode: PERSISTENCE_MODE });
    }

    if (method === "GET" && pathname === "/api/admin/settings") {
      if (!isAdminAuthenticated(req)) {
        return sendJson(req, res, 401, { error: "Unauthorized" });
      }
      const settings = await readSettings();
      return sendJson(req, res, 200, { settings: sanitizeSettingsForAdmin(settings) });
    }

    if (method === "PUT" && pathname === "/api/admin/settings") {
      if (!isAdminAuthenticated(req)) {
        return sendJson(req, res, 401, { error: "Unauthorized" });
      }
      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      }
      const rl = checkRateLimit(`settings:${ip}`, 30, 15 * 60 * 1000);
      if (!rl.allowed) {
        return sendJson(req, res, 429, { error: "Too many settings updates. Please wait." });
      }

      let body;
      try {
        body = await readJsonBody(req, 8192);
      } catch (err) {
        return sendJson(req, res, err.status || 400, { error: err.message });
      }

      const current = await readSettings();
      const next = { ...current };

      if (typeof body.brandName === "string") {
        const cleaned = cleanText(body.brandName, 80);
        if (cleaned.length < 2) return sendJson(req, res, 400, { error: "Brand name must be at least 2 characters." });
        next.brandName = cleaned;
      }
      if (typeof body.whatsappNumber === "string") {
        const digits = cleanDigits(body.whatsappNumber, 15);
        if (digits && (digits.length < 7 || digits.length > 15)) {
          return sendJson(req, res, 400, { error: "Public WhatsApp number must have 7-15 digits (include country code)." });
        }
        next.whatsappNumber = digits;
      }
      if (typeof body.contactEmail === "string") {
        const email = cleanText(body.contactEmail, 120);
        if (email && !isValidEmail(email)) {
          return sendJson(req, res, 400, { error: "Public contact email is invalid." });
        }
        next.contactEmail = email;
      }
      if (typeof body.defaultNotifyChannel === "string") {
        if (!ALLOWED_CHANNELS.has(body.defaultNotifyChannel)) {
          return sendJson(req, res, 400, { error: "Invalid notification channel." });
        }
        next.defaultNotifyChannel = body.defaultNotifyChannel;
      }
      if (typeof body.gmailUser === "string") {
        const gu = cleanText(body.gmailUser, 120);
        if (gu && !isValidEmail(gu)) {
          return sendJson(req, res, 400, { error: "Gmail sender address is invalid." });
        }
        next.gmailUser = gu;
      }
      if (body.clearGmailAppPassword === true) {
        next.gmailAppPassword = "";
      } else if (typeof body.gmailAppPassword === "string" && body.gmailAppPassword.trim() !== "") {
        next.gmailAppPassword = body.gmailAppPassword.replace(/\s+/g, "").slice(0, 64);
      }
      if (typeof body.notifyEmail === "string") {
        const ne = cleanText(body.notifyEmail, 120);
        if (ne && !isValidEmail(ne)) {
          return sendJson(req, res, 400, { error: "Alert recipient email is invalid." });
        }
        next.notifyEmail = ne;
      }
      if (typeof body.whatsappPhoneNumberId === "string") {
        next.whatsappPhoneNumberId = cleanText(body.whatsappPhoneNumberId, 64);
      }
      if (body.clearWhatsappAccessToken === true) {
        next.whatsappAccessToken = "";
      } else if (typeof body.whatsappAccessToken === "string" && body.whatsappAccessToken.trim() !== "") {
        next.whatsappAccessToken = cleanText(body.whatsappAccessToken, 512);
      }
      if (typeof body.whatsappToNumber === "string") {
        const wto = cleanDigits(body.whatsappToNumber, 15);
        if (wto && (wto.length < 7 || wto.length > 15)) {
          return sendJson(req, res, 400, { error: "WhatsApp alert recipient number must have 7-15 digits." });
        }
        next.whatsappToNumber = wto;
      }

      next.updatedAt = new Date().toISOString();
      await writeSettings(next);
      return sendJson(req, res, 200, { ok: true, settings: sanitizeSettingsForAdmin(next) });
    }

    if (method === "POST" && pathname === "/api/admin/change-passcode") {
      if (!isAdminAuthenticated(req)) {
        return sendJson(req, res, 401, { error: "Unauthorized" });
      }
      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      }
      const rl = checkRateLimit(`passcode:${ip}`, 10, 15 * 60 * 1000);
      if (!rl.allowed) {
        return sendJson(req, res, 429, { error: "Too many passcode change attempts." });
      }

      let body;
      try {
        body = await readJsonBody(req, 4096);
      } catch (err) {
        return sendJson(req, res, err.status || 400, { error: err.message });
      }

      const currentPasscode = typeof body.currentPasscode === "string" ? body.currentPasscode : "";
      const newPasscode = typeof body.newPasscode === "string" ? body.newPasscode : "";
      if (newPasscode.length < 8 || newPasscode.length > 128) {
        return sendJson(req, res, 400, { error: "New passcode must be between 8 and 128 characters." });
      }

      const settings = await readSettings();
      if (!verifyPasscode(currentPasscode, settings.adminPassHash)) {
        return sendJson(req, res, 401, { error: "Current passcode is incorrect." });
      }

      settings.adminPassHash = hashPasscode(newPasscode);
      settings.updatedAt = new Date().toISOString();
      await writeSettings(settings);

      const sessionPayload = Buffer.from(
        JSON.stringify({ role: "admin", exp: Date.now() + 4 * 60 * 60 * 1000 })
      ).toString("base64url");
      const signedSession = signValue(sessionPayload);

      return sendJson(
        req,
        res,
        200,
        { ok: true, message: "Admin passcode updated." },
        { "Set-Cookie": `vivaha_admin=${encodeURIComponent(signedSession)}; ${cookieFlags(req, 14400)}` }
      );
    }

    if (method === "POST" && pathname === "/api/admin/test-gmail") {
      if (!isAdminAuthenticated(req)) return sendJson(req, res, 401, { error: "Unauthorized" });
      if (!verifyCsrf(req)) return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      const rl = checkRateLimit(`testmail:${ip}`, 10, 15 * 60 * 1000);
      if (!rl.allowed) return sendJson(req, res, 429, { error: "Too many test requests. Wait a few minutes." });

      const settings = await readSettings();
      const targetEmail = settings.notifyEmail || settings.gmailUser || settings.contactEmail;
      const result = await sendGmailMessage(settings, {
        to: targetEmail,
        subject: `${settings.brandName} — Test Gmail Alert`,
        bodyLines: [
          `This is a test alert from your ${settings.brandName} admin portal.`,
          `Your automated Gmail inquiry notifications are working properly.`,
          `Timestamp: ${new Date().toISOString()}`
        ].join("\r\n")
      });

      if (!result.sent) {
        const msgMap = {
          not_configured: "Gmail Sender, App Password, or Alert Recipient Email is not configured.",
          auth_failed_535: "Gmail rejected login (535). Use a 16-character Google App Password, not your regular password.",
          timeout: "Connection to smtp.gmail.com timed out.",
          connection_error: "Could not connect to smtp.gmail.com."
        };
        return sendJson(req, res, 400, { ok: false, error: msgMap[result.reason] || `Gmail test failed (${result.reason}).` });
      }
      return sendJson(req, res, 200, { ok: true, message: `Test email sent to ${targetEmail}.` });
    }

    if (method === "POST" && pathname === "/api/admin/test-whatsapp") {
      if (!isAdminAuthenticated(req)) return sendJson(req, res, 401, { error: "Unauthorized" });
      if (!verifyCsrf(req)) return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      const rl = checkRateLimit(`testwa:${ip}`, 10, 15 * 60 * 1000);
      if (!rl.allowed) return sendJson(req, res, 429, { error: "Too many test requests. Wait a few minutes." });

      const settings = await readSettings();
      const result = await sendWhatsAppMessage(
        settings,
        `*${settings.brandName} — Test Alert*\nYour automated WhatsApp inquiry notifications are working properly.`
      );
      if (!result.sent) {
        const msg = result.reason === "not_configured"
          ? "WhatsApp Phone Number ID, Access Token, or Recipient Number is not configured."
          : `WhatsApp test failed (${result.reason}).`;
        return sendJson(req, res, 400, { ok: false, error: msg });
      }
      return sendJson(req, res, 200, { ok: true, message: `Test WhatsApp sent to ${settings.whatsappToNumber || settings.whatsappNumber}.` });
    }

    if (pathname.startsWith("/api/admin/inquiries/")) {
      if (!isAdminAuthenticated(req)) {
        return sendJson(req, res, 401, { error: "Unauthorized" });
      }
      if (!verifyCsrf(req)) {
        return sendJson(req, res, 403, { error: "Invalid CSRF token." });
      }

      const rest = pathname.slice("/api/admin/inquiries/".length);
      const isResend = rest.endsWith("/resend");
      const rawId = isResend ? rest.slice(0, -"/resend".length) : rest;

      let id;
      try {
        id = decodeURIComponent(rawId);
      } catch {
        return sendJson(req, res, 400, { error: "Invalid inquiry ID." });
      }

      if (!/^VIVA-[A-F0-9]{6}$/.test(id)) {
        return sendJson(req, res, 400, { error: "Invalid inquiry ID format." });
      }

      if (method === "POST" && isResend) {
        const updated = await dispatchAlerts(id);
        if (!updated) return sendJson(req, res, 404, { error: "Inquiry not found." });
        return sendJson(req, res, 200, { ok: true, inquiry: updated });
      }

      if (method === "PATCH" && !isResend) {
        let body;
        try {
          body = await readJsonBody(req, 8192);
        } catch (err) {
          return sendJson(req, res, err.status || 400, { error: err.message });
        }

        const list = await readInquiries();
        const target = list.find((item) => item.id === id);
        if (!target) return sendJson(req, res, 404, { error: "Inquiry not found." });

        if (body.status !== undefined) {
          if (!ALLOWED_STATUSES.has(body.status)) {
            return sendJson(req, res, 400, { error: "Invalid status value." });
          }
          target.status = body.status;
        }
        if (body.names !== undefined) {
          const names = cleanText(body.names, 100);
          if (names.length < 2) return sendJson(req, res, 400, { error: "Couple names must be at least 2 characters." });
          target.names = names;
        }
        if (body.phone !== undefined) {
          const phone = cleanText(body.phone, 30);
          if (!isValidPhone(phone)) return sendJson(req, res, 400, { error: "Phone must have 7-15 digits." });
          target.phone = phone;
        }
        if (body.email !== undefined) {
          const email = cleanText(body.email, 120);
          if (email && !isValidEmail(email)) return sendJson(req, res, 400, { error: "Invalid email address." });
          target.email = email;
        }
        if (body.date !== undefined) {
          const date = cleanText(body.date, 80);
          if (date.length < 3) return sendJson(req, res, 400, { error: "Wedding month & city must be at least 3 characters." });
          target.date = date;
        }
        if (body.collection !== undefined) {
          const collection = cleanText(body.collection, 60);
          if (!ALLOWED_COLLECTIONS.has(collection)) return sendJson(req, res, 400, { error: "Invalid event focus." });
          target.collection = collection;
        }
        if (body.notes !== undefined) {
          target.notes = cleanText(body.notes, 1000);
        }

        target.updatedAt = new Date().toISOString();
        await writeInquiries(list);
        return sendJson(req, res, 200, { ok: true, inquiry: target });
      }

      if (method === "DELETE" && !isResend) {
        const list = await readInquiries();
        const next = list.filter((item) => item.id !== id);
        if (next.length === list.length) {
          return sendJson(req, res, 404, { error: "Inquiry not found." });
        }
        await writeInquiries(next);
        return sendJson(req, res, 200, { ok: true });
      }
    }

    if (pathname.startsWith("/api/")) {
      return sendJson(req, res, 404, { error: "Endpoint not found" });
    }

    if (method !== "GET" && method !== "HEAD") {
      setSecurityHeaders(req, res, false);
      res.writeHead(405);
      return res.end("Method Not Allowed");
    }

    return serveStatic(req, res, pathname);
  } catch (err) {
    console.error("Unhandled request error:", err);
    if (!res.headersSent) {
      return sendJson(req, res, 500, { error: "Internal server error" });
    }
    res.end();
  }
}

module.exports = handleRequest;

if (require.main === module && !IS_VERCEL) {
  const server = http.createServer(handleRequest);
  server.requestTimeout = 10000;
  server.headersTimeout = 5000;
  server.keepAliveTimeout = 5000;

  server.listen(PORT, HOST, () => {
    console.log(`Vivaha Atelier server listening at http://${HOST}:${PORT}`);
    console.log(`Admin portal: http://${HOST}:${PORT}/admin`);
  });
}
