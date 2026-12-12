import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isValidVpa, validateOutboundWebhookUrl } from '../packages/common/src/index.js';
import { hashApiKey } from '../packages/db/src/repositories/merchant.repository.js';
import { generateQrSvg } from '../packages/core/src/qr.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const COOKIE_NAME = 'aradhya_merchant_session';

function getSessionSecret() {
  return process.env.JWT_SECRET || process.env.ENCRYPTION_MASTER_KEY || process.env.ADMIN_API_TOKEN || 'aradhya-pay-fallback-secret';
}

function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hashHex] = stored.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function signSession(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', getSessionSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verifySession(token) {
  if (!token || !token.includes('.')) return null;
  const [data, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', getSessionSecret()).update(data).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (parsed.exp && Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) raw = raw.slice(0, 1024 * 1024);
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve({});
      }
    });
    req.on('error', () => resolve({}));
  });
}

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

function json(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...SEC_HEADERS, ...extraHeaders });
  res.end(JSON.stringify(data));
}

function isAdminAuthorized(req) {
  const expected = process.env.ADMIN_API_TOKEN || '';
  if (!expected) return false;
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return false;
  const token = auth.slice(7).trim();
  const a = Buffer.from(token);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function initMerchantPortalSchema(db) {
  const rawDb = db.db || db;
  rawDb.exec(`
    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS merchant_accounts (
      id TEXT PRIMARY KEY,
      merchant_id TEXT UNIQUE NOT NULL,
      owner_name TEXT NOT NULL,
      business_name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      mobile TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      api_key TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'ACTIVE',
      fee_percent REAL,
      flat_fee_paise INTEGER,
      upi_id TEXT,
      registration_fee_paid_inr REAL DEFAULT 0,
      registration_utr TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS merchant_registrations (
      id TEXT PRIMARY KEY,
      owner_name TEXT NOT NULL,
      business_name TEXT NOT NULL,
      email TEXT NOT NULL,
      mobile TEXT NOT NULL,
      upi_id TEXT,
      password_hash TEXT NOT NULL,
      amount_inr REAL NOT NULL,
      platform_upi_id TEXT NOT NULL,
      utr TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'AWAITING_PAYMENT',
      merchant_id TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS merchant_password_resets (
      account_id TEXT PRIMARY KEY,
      otp_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS merchant_reg_otps (
      mobile TEXT PRIMARY KEY,
      otp_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  try { rawDb.exec('ALTER TABLE merchant_accounts ADD COLUMN registration_fee_paid_inr REAL DEFAULT 0;'); } catch {}
  try { rawDb.exec('ALTER TABLE merchant_accounts ADD COLUMN registration_utr TEXT;'); } catch {}

  const defaults = [
    ['registration_fee_inr', '2999'],
    ['platform_upi_id', '6201567570@cnrb'],
    ['default_fee_percent', '0'],
    ['default_flat_fee_paise', '0'],
    ['auto_approve_merchants', 'false'],
    ['openwa_api_url', 'https://whatsmsg.in/api'],
    ['openwa_session_id', 'rohan-id'],
    ['openwa_api_key', 'owa_k1_5a6b05ce410e7d34c5746944559635b86236c1e1148db4af50bf85bffa5e2e18']
  ];
  const stmt = rawDb.prepare('INSERT OR IGNORE INTO platform_settings (key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) stmt.run(k, v);

  // Enforce zero per-transaction fee unless explicitly customized
  rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('default_fee_percent', '0', datetime('now'))").run();
  rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('default_flat_fee_paise', '0', datetime('now'))").run();
}

export function getPlatformChargeConfig(db) {
  const rawDb = db.db || db;
  const rows = rawDb.prepare('SELECT key, value FROM platform_settings').all();
  const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return {
    registrationFeeInr: Number(map.registration_fee_inr ?? 2999),
    platformUpiId: map.platform_upi_id || '6201567570@cnrb',
    defaultFeePercent: Number(map.default_fee_percent ?? 0),
    defaultFlatFeePaise: Number(map.default_flat_fee_paise ?? 0),
    defaultFlatFeeInr: Number(map.default_flat_fee_paise ?? 0) / 100,
    autoApproveMerchants: map.auto_approve_merchants === 'true',
    openwaApiUrl: map.openwa_api_url || 'https://whatsmsg.in/api',
    openwaSessionId: map.openwa_session_id || 'rohan-id',
    openwaApiKey: map.openwa_api_key || ''
  };
}

export async function sendViaOpenWa(db, to, text) {
  const cfg = getPlatformChargeConfig(db);
  const apiUrl = String(cfg.openwaApiUrl || '').trim().replace(/\/+$/, '');
  const sessionInput = String(cfg.openwaSessionId || '').trim();
  const apiKey = String(cfg.openwaApiKey || '').trim();
  if (!apiUrl || !sessionInput || !apiKey) {
    return { success: false, error: 'OpenWA is not configured' };
  }

  let digits = String(to || '').replace(/[^0-9]/g, '');
  if (digits.length === 10) digits = `91${digits}`;
  const chatId = `${digits}@c.us`;

  try {
    // Resolve session name (e.g. "rohan-id") to OpenWA UUID if needed
    let targetSessionId = sessionInput;
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sessionInput);
    if (!isUuid) {
      const listRes = await fetch(`${apiUrl}/sessions`, {
        headers: { 'X-API-Key': apiKey },
        signal: AbortSignal.timeout(8000)
      });
      if (listRes.ok) {
        const listJson = await listRes.json();
        const sessions = Array.isArray(listJson) ? listJson : (listJson.value || listJson.sessions || []);
        const found = sessions.find((s) => s.name === sessionInput || s.id === sessionInput);
        if (found?.id) targetSessionId = found.id;
      }
    }

    const sendRes = await fetch(`${apiUrl}/sessions/${encodeURIComponent(targetSessionId)}/messages/send-text`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': apiKey
      },
      body: JSON.stringify({ chatId, text }),
      signal: AbortSignal.timeout(10000)
    });
    const body = await sendRes.json().catch(() => ({}));
    if (!sendRes.ok) {
      return { success: false, delivered: false, error: body.message || body.error || `OpenWA HTTP ${sendRes.status}` };
    }
    return { success: true, delivered: true, provider: 'openwa', sessionId: targetSessionId, data: body };
  } catch (err) {
    return { success: false, delivered: false, error: err?.message || 'WhatsApp gateway request failed' };
  }
}

const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'tempmail.com', 'temp-mail.org', 'temp-mail.io', '10minutemail.com', '10minutemail.net',
  'guerrillamail.com', 'guerrillamailblock.com', 'sharklasers.com', 'grr.la',
  'mailinator.com', 'yopmail.com', 'yopmail.fr', 'yopmail.net', 'trashmail.com',
  'throwawaymail.com', 'fakeinbox.com', 'getnada.com', 'mohmal.com', 'maildrop.cc',
  'dispostable.com', 'minutemail.com', 'spam4.me', 'burnermail.io', 'emailondeck.com',
  'tempail.com', 'mailnesia.com', 'mintemail.com', 'tempr.email', 'discard.email',
  'mytemp.email', 'example.com', 'test.com', 'invalid.com', 'fake.com'
]);

async function validateRealEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean)) {
    return { valid: false, error: 'Please enter a valid email address.' };
  }
  const domain = clean.split('@')[1];
  for (const bad of DISPOSABLE_EMAIL_DOMAINS) {
    if (domain === bad || domain.endsWith('.' + bad)) {
      return { valid: false, error: 'Temporary or disposable email addresses are not allowed. Please use a real email address.' };
    }
  }
  try {
    const mx = await Promise.race([
      dns.promises.resolveMx(domain),
      new Promise((_, reject) => setTimeout(() => reject(new Error('DNS_TIMEOUT')), 3000))
    ]);
    if (!Array.isArray(mx) || mx.length === 0) {
      return { valid: false, error: 'This email domain cannot receive emails. Please use a real email address.' };
    }
  } catch (err) {
    if (err?.code === 'ENOTFOUND' || err?.code === 'ENODATA' || err?.code === 'ENOTIMP') {
      return { valid: false, error: 'Fake or non-existent email domain. Please enter a real email address.' };
    }
  }
  return { valid: true };
}

export function computeChargePaise(amountPaise, feePercent, flatFeePaise) {
  const pct = Math.max(0, Number(feePercent || 0));
  const flat = Math.max(0, Math.round(Number(flatFeePaise || 0)));
  const fee = Math.round((amountPaise * pct) / 100) + flat;
  const boundedFee = Math.min(fee, amountPaise);
  return {
    grossPaise: amountPaise,
    feePaise: boundedFee,
    netPaise: Math.max(0, amountPaise - boundedFee)
  };
}

export function createMerchantPortalHandler({ db, paymentRawServer, gmailPoller = null, brandName, singleOrigin }) {
  const rawDb = db.db || db;
  initMerchantPortalSchema(rawDb);
  const portalHtml = fs.readFileSync(path.join(__dirname, 'merchant-portal.html'), 'utf8');
  const chargesAdminHtml = fs.readFileSync(path.join(__dirname, 'admin-charges.html'), 'utf8');

  function getAuthenticatedMerchant(req) {
    const cookies = parseCookies(req);
    const session = verifySession(cookies[COOKIE_NAME]);
    if (!session?.accountId) return null;
    return rawDb.prepare('SELECT * FROM merchant_accounts WHERE id = ?').get(session.accountId) || null;
  }

  function provisionMerchantFromRegistration(reg) {
    const accountId = crypto.randomUUID();
    const merchantId = crypto.randomUUID();
    const apiKey = `ap_live_${crypto.randomBytes(20).toString('hex')}`;
    const apiKeyHash = hashApiKey(apiKey);
    const webhookSecret = crypto.randomBytes(32).toString('hex');
    const slugBase = reg.business_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'merchant';
    const slug = `${slugBase}-${crypto.randomBytes(3).toString('hex')}`;
    const branding = JSON.stringify({
      appName: reg.business_name,
      primaryColor: '#0ea5e9',
      envMode: 'production',
      customDomain: singleOrigin
    });

    rawDb.exec('BEGIN');
    try {
      rawDb.prepare(`
        INSERT INTO merchants (id, business_name, slug, contact_email, contact_phone, webhook_url, webhook_secret, api_key_hash, branding)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(merchantId, reg.business_name, slug, reg.email, reg.mobile, null, webhookSecret, apiKeyHash, branding);

      if (reg.upi_id) {
        rawDb.prepare(`
          INSERT INTO payment_receiving_accounts (id, merchant_id, upi_id, payee_name, is_merchant_enabled, is_active, is_slot_busy)
          VALUES (?, ?, ?, ?, 1, 1, 0)
        `).run(crypto.randomUUID(), merchantId, reg.upi_id, reg.business_name);
      }

      rawDb.prepare(`
        INSERT INTO merchant_accounts (
          id, merchant_id, owner_name, business_name, email, mobile, password_hash,
          api_key, status, upi_id, registration_fee_paid_inr, registration_utr
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
      `).run(
        accountId,
        merchantId,
        reg.owner_name,
        reg.business_name,
        reg.email,
        reg.mobile,
        reg.password_hash,
        apiKey,
        reg.upi_id || null,
        reg.amount_inr,
        reg.utr || null
      );

      rawDb.prepare(`
        UPDATE merchant_registrations
        SET status = 'APPROVED', merchant_id = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(merchantId, reg.id);

      rawDb.exec('COMMIT');
    } catch (err) {
      try { rawDb.exec('ROLLBACK'); } catch {}
      throw err;
    }

    return { accountId, merchantId, apiKey };
  }

  function tryAutoVerifyRegistration(reg) {
    if (!reg || (reg.status !== 'PAYMENT_SUBMITTED' && reg.status !== 'AWAITING_PAYMENT')) return null;
    const existingAcc = rawDb.prepare('SELECT id, merchant_id FROM merchant_accounts WHERE email = ?').get(reg.email);
    if (existingAcc) {
      rawDb.prepare(`
        UPDATE merchant_registrations
        SET status = 'APPROVED', merchant_id = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(existingAcc.merchant_id, reg.id);
      return { accountId: existingAcc.id, merchantId: existingAcc.merchant_id };
    }

    const expectedPaise = Math.round(Number(reg.amount_inr) * 100);
    let obs = null;

    // 1. Exact or normalized UTR match when merchant submitted UTR
    if (reg.utr) {
      const cleanUtr = String(reg.utr).trim().toUpperCase();
      const trimmedUtr = cleanUtr.replace(/^0+/, '') || cleanUtr;
      obs = rawDb.prepare(`
        SELECT id, bank_reference_number FROM payment_observations
        WHERE amount_paise = ?
          AND attributed_payment_id IS NULL
          AND attribution_status IN ('UNATTRIBUTED', 'UNRESOLVED', 'AMBIGUOUS')
          AND (
            UPPER(TRIM(COALESCE(bank_reference_number, ''))) = ?
            OR LTRIM(UPPER(TRIM(COALESCE(bank_reference_number, ''))), '0') = ?
            OR UPPER(COALESCE(raw_payload, '')) LIKE ?
          )
        ORDER BY created_at DESC
        LIMIT 1
      `).get(expectedPaise, cleanUtr, trimmedUtr, `%${cleanUtr}%`);
    }

    // 2. Automatic zero-UTR match: match unattributed credit received for this registration
    if (!obs && reg.status === 'AWAITING_PAYMENT') {
      const candidates = rawDb.prepare(`
        SELECT po.id, po.bank_reference_number, po.raw_payload
        FROM payment_observations po
        WHERE po.amount_paise = ?
          AND po.attributed_payment_id IS NULL
          AND po.attribution_status IN ('UNATTRIBUTED', 'UNRESOLVED', 'AMBIGUOUS')
          AND datetime(po.created_at) >= datetime(?, '-5 minutes')
          AND NOT EXISTS (
            SELECT 1 FROM merchant_registrations mr
            WHERE mr.status = 'APPROVED'
              AND mr.utr IS NOT NULL
              AND UPPER(TRIM(mr.utr)) = UPPER(TRIM(COALESCE(po.bank_reference_number, '')))
          )
        ORDER BY po.created_at DESC
        LIMIT 5
      `).all(expectedPaise, reg.created_at);

      if (candidates.length >= 1) {
        const note = `ARP-${reg.id.slice(0, 8).toUpperCase()}`;
        const noteMatch = candidates.find((c) => String(c.raw_payload || '').toUpperCase().includes(note));
        if (noteMatch) {
          obs = noteMatch;
        } else {
          // Match if this is the latest active AWAITING_PAYMENT registration for this amount
          const latestWaiting = rawDb.prepare(`
            SELECT id FROM merchant_registrations
            WHERE status = 'AWAITING_PAYMENT'
              AND ROUND(amount_inr * 100) = ?
              AND datetime(created_at) >= datetime('now', '-60 minutes')
            ORDER BY created_at DESC, rowid DESC
            LIMIT 1
          `).get(expectedPaise);
          if (!latestWaiting || latestWaiting.id === reg.id) {
            obs = candidates[0];
          }
        }
      }

      if (obs && obs.bank_reference_number && !reg.utr) {
        reg.utr = obs.bank_reference_number;
        rawDb.prepare("UPDATE merchant_registrations SET utr = ?, updated_at = datetime('now') WHERE id = ?")
          .run(obs.bank_reference_number, reg.id);
      }
    }

    if (!obs) return null;

    const created = provisionMerchantFromRegistration(reg);
    rawDb.prepare(`
      UPDATE payment_observations
      SET attribution_status = 'ATTRIBUTED'
      WHERE id = ?
    `).run(obs.id);
    return created;
  }

  return async function handleMerchantPortal(req, res, pathname) {
    // 1. HTML Pages
    if (
      req.method === 'GET' &&
      (pathname === '/register' ||
        pathname === '/merchant' ||
        pathname === '/merchant/login' ||
        pathname === '/merchant/register')
    ) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', ...SEC_HEADERS });
      res.end(portalHtml.replaceAll('{{BRAND_NAME}}', brandName));
      return true;
    }

    if (req.method === 'GET' && pathname === '/admin/charges') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', ...SEC_HEADERS });
      res.end(chargesAdminHtml.replaceAll('{{BRAND_NAME}}', brandName));
      return true;
    }

    // 2. Public Pricing/Charges info
    if (req.method === 'GET' && pathname === '/api/public/charges') {
      const cfg = getPlatformChargeConfig(rawDb);
      json(res, 200, {
        registrationFeeInr: cfg.registrationFeeInr,
        platformUpiId: cfg.platformUpiId,
        feePercent: cfg.defaultFeePercent,
        flatFeeInr: cfg.defaultFlatFeeInr
      });
      return true;
    }

    // 3.0 Send & Verify WhatsApp OTP before Registration Payment
    if (req.method === 'POST' && pathname === '/api/public/merchants/register-send-wa-otp') {
      const body = await readJsonBody(req);
      const mobile10 = String(body.mobile || '').replace(/[^0-9]/g, '').slice(-10);
      if (!/^[6-9]\d{9}$/.test(mobile10)) {
        json(res, 400, { error: 'Please enter a valid 10-digit Indian WhatsApp mobile number.' });
        return true;
      }

      const existing = rawDb.prepare('SELECT created_at FROM merchant_reg_otps WHERE mobile = ?').get(mobile10);
      if (existing?.created_at) {
        const elapsedMs = Date.now() - new Date(existing.created_at + 'Z').getTime();
        if (Number.isFinite(elapsedMs) && elapsedMs < 35000) {
          const waitSec = Math.ceil((35000 - elapsedMs) / 1000);
          json(res, 429, { error: `Please wait ${waitSec}s before resending WhatsApp OTP.` });
          return true;
        }
      }

      const otpCode = String(crypto.randomInt(100000, 1000000));
      const otpHash = crypto.createHash('sha256').update(otpCode).digest('hex');
      rawDb.prepare(`
        INSERT OR REPLACE INTO merchant_reg_otps (mobile, otp_hash, attempts, expires_at, created_at)
        VALUES (?, ?, 0, datetime('now', '+10 minutes'), datetime('now'))
      `).run(mobile10, otpHash);

      const waRes = await sendViaOpenWa(
        rawDb,
        mobile10,
        `*${brandName} — Merchant Signup Verification*\n\nYour WhatsApp verification code is: *${otpCode}*\n\nValid for 10 minutes. Enter this code to continue your Merchant ID registration.`
      );
      if (!waRes?.success) {
        rawDb.prepare('DELETE FROM merchant_reg_otps WHERE mobile = ?').run(mobile10);
        json(res, 400, { error: 'Could not deliver OTP on WhatsApp. Please ensure this number is active on WhatsApp.' });
        return true;
      }

      json(res, 200, { success: true, message: `6-digit verification code sent to +91 ${mobile10} on WhatsApp.` });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/public/merchants/register-verify-wa-otp') {
      const body = await readJsonBody(req);
      const mobile10 = String(body.mobile || '').replace(/[^0-9]/g, '').slice(-10);
      const otp = String(body.otp || '').trim();
      if (!/^[6-9]\d{9}$/.test(mobile10) || !/^\d{6}$/.test(otp)) {
        json(res, 400, { error: 'Valid 10-digit WhatsApp number and 6-digit OTP are required.' });
        return true;
      }
      const row = rawDb.prepare("SELECT * FROM merchant_reg_otps WHERE mobile = ? AND expires_at > datetime('now')").get(mobile10);
      if (!row) {
        json(res, 400, { error: 'WhatsApp OTP expired or not sent. Please click Send OTP again.' });
        return true;
      }
      if (Number(row.attempts || 0) >= 5) {
        rawDb.prepare('DELETE FROM merchant_reg_otps WHERE mobile = ?').run(mobile10);
        json(res, 429, { error: 'Too many wrong attempts. Please request a new WhatsApp OTP.' });
        return true;
      }
      const presentedHash = crypto.createHash('sha256').update(otp).digest('hex');
      const a = Buffer.from(presentedHash, 'hex');
      const b = Buffer.from(row.otp_hash, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        rawDb.prepare('UPDATE merchant_reg_otps SET attempts = attempts + 1 WHERE mobile = ?').run(mobile10);
        json(res, 401, { error: 'Invalid WhatsApp verification code. Please try again.' });
        return true;
      }
      rawDb.prepare('DELETE FROM merchant_reg_otps WHERE mobile = ?').run(mobile10);
      const waVerifiedToken = signSession({ regWaMobile: mobile10, exp: Date.now() + 20 * 60 * 1000 });
      json(res, 200, { success: true, waVerifiedToken, message: 'WhatsApp number verified!' });
      return true;
    }

    // 3a. Step 1 of Merchant Signup: Initialize ₹2,999 UPI Payment
    if (req.method === 'POST' && pathname === '/api/public/merchants/register-init') {
      const body = await readJsonBody(req);
      const ownerName = String(body.ownerName || '').trim();
      const businessName = String(body.businessName || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const mobile = String(body.mobile || '').trim();
      const mobile10 = mobile.replace(/[^0-9]/g, '').slice(-10);
      const password = String(body.password || '');
      const upiId = String(body.upiId || '').trim();
      const waVerifiedToken = String(body.waVerifiedToken || '').trim();

      if (!ownerName || !businessName || !email || !mobile || password.length < 6) {
        json(res, 400, { error: 'Please fill all required fields (password min 6 chars).' });
        return true;
      }
      const emailCheck = await validateRealEmail(email);
      if (!emailCheck.valid) {
        json(res, 400, { error: emailCheck.error });
        return true;
      }
      if (!/^[6-9]\d{9}$/.test(mobile10)) {
        json(res, 400, { error: 'Please enter a valid 10-digit Indian WhatsApp mobile number.' });
        return true;
      }
      const waSession = verifySession(waVerifiedToken);
      if (!waSession || waSession.regWaMobile !== mobile10) {
        json(res, 400, { error: 'Please verify your WhatsApp number with the 6-digit OTP before proceeding.' });
        return true;
      }
      if (upiId && !isValidVpa(upiId)) {
        json(res, 400, { error: 'Invalid receiving UPI ID format (e.g. name@bank).' });
        return true;
      }

      const existing = rawDb.prepare('SELECT id FROM merchant_accounts WHERE email = ?').get(email);
      if (existing) {
        json(res, 409, { error: 'This email is already registered. Please sign in.' });
        return true;
      }

      const cfg = getPlatformChargeConfig(rawDb);
      const regId = crypto.randomUUID();
      const note = `ARP-${regId.slice(0, 8).toUpperCase()}`;
      const amountStr = Number(cfg.registrationFeeInr).toFixed(2);
      const upiUri = `upi://pay?pa=${encodeURIComponent(cfg.platformUpiId)}&pn=${encodeURIComponent(brandName)}&am=${amountStr}&cu=INR&tn=${encodeURIComponent(note)}`;
      const qrSvg = generateQrSvg(upiUri, 220);

      rawDb.prepare(`
        INSERT INTO merchant_registrations (
          id, owner_name, business_name, email, mobile, upi_id, password_hash,
          amount_inr, platform_upi_id, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'AWAITING_PAYMENT')
      `).run(regId, ownerName, businessName, email, mobile, upiId || null, hashPassword(password), cfg.registrationFeeInr, cfg.platformUpiId);

      json(res, 201, {
        success: true,
        registrationId: regId,
        amountInr: cfg.registrationFeeInr,
        platformUpiId: cfg.platformUpiId,
        paymentNote: note,
        upiUri,
        qrSvg
      });
      return true;
    }

    // 3b. Step 2 of Merchant Signup: Submit UTR after paying ₹2,999
    if (req.method === 'POST' && pathname === '/api/public/merchants/register-submit-utr') {
      const body = await readJsonBody(req);
      const regId = String(body.registrationId || '').trim();
      const utr = String(body.utr || '').trim().toUpperCase();

      if (!regId || !/^[A-Z0-9]{10,22}$/.test(utr)) {
        json(res, 400, { error: 'Please enter a valid 10–22 character UPI UTR / Reference number.' });
        return true;
      }

      const reg = rawDb.prepare('SELECT * FROM merchant_registrations WHERE id = ?').get(regId);
      if (!reg) {
        json(res, 404, { error: 'Registration session not found.' });
        return true;
      }
      if (reg.status === 'APPROVED') {
        json(res, 200, { success: true, status: 'APPROVED' });
        return true;
      }

      const dup = rawDb.prepare('SELECT id FROM merchant_registrations WHERE utr = ? AND id != ?').get(utr, regId);
      if (dup) {
        json(res, 409, { error: 'This UTR number has already been submitted.' });
        return true;
      }

      rawDb.prepare(`
        UPDATE merchant_registrations
        SET utr = ?, status = 'PAYMENT_SUBMITTED', updated_at = datetime('now')
        WHERE id = ?
      `).run(utr, regId);

      if (gmailPoller) {
        try {
          if (gmailPoller.lifecycleState !== 'ACTIVE' || !gmailPoller.isRunning) {
            await gmailPoller.startBootLifecycle();
          }
          await gmailPoller.pollCycle();
        } catch {}
      }

      const updatedReg = rawDb.prepare('SELECT * FROM merchant_registrations WHERE id = ?').get(regId);
      const autoCreated = tryAutoVerifyRegistration(updatedReg);
      if (autoCreated) {
        const token = signSession({ accountId: autoCreated.accountId, merchantId: autoCreated.merchantId, exp: Date.now() + 7 * 24 * 3600 * 1000 });
        json(
          res,
          200,
          { success: true, status: 'APPROVED', message: 'Payment automatically verified! Merchant ID activated.' },
          { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${7 * 24 * 3600}` }
        );
        return true;
      }

      json(res, 200, {
        success: true,
        status: 'PAYMENT_SUBMITTED',
        message: 'UTR submitted! Waiting for automatic bank confirmation...'
      });
      return true;
    }

    // 3c. Poll registration status (auto-logs in once Admin approves)
    if (req.method === 'GET' && pathname === '/api/public/merchants/register-status') {
      const url = new URL(req.url, singleOrigin);
      const regId = String(url.searchParams.get('id') || '').trim();
      let reg = rawDb.prepare('SELECT * FROM merchant_registrations WHERE id = ?').get(regId);
      if (!reg) {
        json(res, 404, { error: 'Registration not found' });
        return true;
      }
      if (reg.status === 'PAYMENT_SUBMITTED' || reg.status === 'AWAITING_PAYMENT') {
        if (gmailPoller) {
          try {
            if (gmailPoller.lifecycleState !== 'ACTIVE' || !gmailPoller.isRunning) {
              await gmailPoller.startBootLifecycle();
            }
            await gmailPoller.pollCycle();
          } catch {}
        }
        const autoCreated = tryAutoVerifyRegistration(reg);
        if (autoCreated) {
          reg = rawDb.prepare('SELECT * FROM merchant_registrations WHERE id = ?').get(regId);
        }
      }
      if (reg.status === 'APPROVED' && reg.merchant_id) {
        const acc = rawDb.prepare('SELECT id, merchant_id FROM merchant_accounts WHERE merchant_id = ?').get(reg.merchant_id);
        if (acc) {
          const token = signSession({ accountId: acc.id, merchantId: acc.merchant_id, exp: Date.now() + 7 * 24 * 3600 * 1000 });
          json(
            res,
            200,
            { status: reg.status, businessName: reg.business_name, amountInr: reg.amount_inr, utr: reg.utr },
            { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${7 * 24 * 3600}` }
          );
          return true;
        }
      }
      json(res, 200, { status: reg.status, businessName: reg.business_name, amountInr: reg.amount_inr, utr: reg.utr });
      return true;
    }

    // 4. Merchant Login
    if (req.method === 'POST' && pathname === '/api/public/merchants/login') {
      const body = await readJsonBody(req);
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const acc = rawDb.prepare('SELECT * FROM merchant_accounts WHERE email = ?').get(email);
      if (!acc || !verifyPassword(password, acc.password_hash)) {
        json(res, 401, { error: 'Invalid email or password.' });
        return true;
      }
      const token = signSession({ accountId: acc.id, merchantId: acc.merchant_id, exp: Date.now() + 7 * 24 * 3600 * 1000 });
      json(
        res,
        200,
        { success: true, merchantId: acc.merchant_id, businessName: acc.business_name, status: acc.status },
        { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${7 * 24 * 3600}` }
      );
      return true;
    }

    // 4b. Merchant Forgot Login ID / Password (Send WhatsApp OTP via OpenWA)
    if (req.method === 'POST' && pathname === '/api/public/merchants/forgot-password-init') {
      const body = await readJsonBody(req);
      const identifier = String(body.identifier || body.email || body.mobile || '').trim();
      if (!identifier) {
        json(res, 400, { error: 'Please enter your registered Email or 10-digit Mobile number.' });
        return true;
      }
      const digits = identifier.replace(/[^0-9]/g, '').slice(-10);
      const acc = identifier.includes('@')
        ? rawDb.prepare('SELECT * FROM merchant_accounts WHERE LOWER(email) = ? LIMIT 1').get(identifier.toLowerCase())
        : (digits.length === 10
            ? rawDb.prepare('SELECT * FROM merchant_accounts WHERE substr(replace(replace(mobile, "+", ""), " ", ""), -10) = ? LIMIT 1').get(digits)
            : null);

      if (!acc) {
        json(res, 404, { error: 'No merchant account found with that email or mobile number.' });
        return true;
      }

      const existingReset = rawDb.prepare('SELECT created_at FROM merchant_password_resets WHERE account_id = ?').get(acc.id);
      if (existingReset?.created_at) {
        const elapsedMs = Date.now() - new Date(existingReset.created_at + 'Z').getTime();
        if (Number.isFinite(elapsedMs) && elapsedMs < 45000) {
          const waitSec = Math.ceil((45000 - elapsedMs) / 1000);
          json(res, 429, { error: `Please wait ${waitSec}s before requesting another OTP.` });
          return true;
        }
      }

      const otpCode = String(crypto.randomInt(100000, 1000000));
      const otpHash = crypto.createHash('sha256').update(otpCode).digest('hex');
      rawDb.prepare(`
        INSERT OR REPLACE INTO merchant_password_resets (account_id, otp_hash, attempts, expires_at, created_at)
        VALUES (?, ?, 0, datetime('now', '+5 minutes'), datetime('now'))
      `).run(acc.id, otpHash);

      const waRes = await sendViaOpenWa(
        rawDb,
        acc.mobile,
        `*${brandName} — Account Recovery*\n\nYour password reset OTP is: *${otpCode}*\nLogin Email: ${acc.email}\n\nValid for 5 minutes. Do not share this OTP with anyone.`
      );
      if (!waRes?.success) {
        rawDb.prepare('DELETE FROM merchant_password_resets WHERE account_id = ?').run(acc.id);
        json(res, 502, { error: waRes?.error || 'Failed to send WhatsApp OTP. Please contact support.' });
        return true;
      }

      const [eUser, eDom] = String(acc.email).split('@');
      const maskedEmail = eUser.slice(0, 2) + '***@' + (eDom || '');
      const mob10 = String(acc.mobile).replace(/[^0-9]/g, '').slice(-10);
      const maskedMobile = mob10.length === 10 ? `+91 ******${mob10.slice(-4)}` : 'your WhatsApp';

      json(res, 200, {
        success: true,
        maskedEmail,
        maskedMobile,
        message: `OTP sent to ${maskedMobile} on WhatsApp.`
      });
      return true;
    }

    // 4c. Merchant Forgot Password Verify & Reset
    if (req.method === 'POST' && pathname === '/api/public/merchants/forgot-password-reset') {
      const body = await readJsonBody(req);
      const identifier = String(body.identifier || body.email || body.mobile || '').trim();
      const otp = String(body.otp || '').trim();
      const newPassword = String(body.newPassword || '');

      if (!identifier || !/^\d{6}$/.test(otp)) {
        json(res, 400, { error: 'Valid email/mobile and 6-digit OTP are required.' });
        return true;
      }
      if (newPassword.length < 6) {
        json(res, 400, { error: 'New password must be at least 6 characters.' });
        return true;
      }

      const digits = identifier.replace(/[^0-9]/g, '').slice(-10);
      const acc = identifier.includes('@')
        ? rawDb.prepare('SELECT * FROM merchant_accounts WHERE LOWER(email) = ? LIMIT 1').get(identifier.toLowerCase())
        : (digits.length === 10
            ? rawDb.prepare('SELECT * FROM merchant_accounts WHERE substr(replace(replace(mobile, "+", ""), " ", ""), -10) = ? LIMIT 1').get(digits)
            : null);

      if (!acc) {
        json(res, 404, { error: 'Merchant account not found.' });
        return true;
      }

      const row = rawDb.prepare(`
        SELECT * FROM merchant_password_resets
        WHERE account_id = ? AND expires_at > datetime('now')
      `).get(acc.id);
      if (!row) {
        json(res, 400, { error: 'OTP expired or not requested. Please request a new OTP.' });
        return true;
      }
      if (Number(row.attempts || 0) >= 5) {
        rawDb.prepare('DELETE FROM merchant_password_resets WHERE account_id = ?').run(acc.id);
        json(res, 429, { error: 'Too many invalid attempts. Please request a new OTP.' });
        return true;
      }

      const presentedHash = crypto.createHash('sha256').update(otp).digest('hex');
      const a = Buffer.from(presentedHash, 'hex');
      const b = Buffer.from(row.otp_hash, 'hex');
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        rawDb.prepare('UPDATE merchant_password_resets SET attempts = attempts + 1 WHERE account_id = ?').run(acc.id);
        json(res, 401, { error: 'Invalid OTP. Please check your WhatsApp and try again.' });
        return true;
      }

      rawDb.prepare("UPDATE merchant_accounts SET password_hash = ?, updated_at = datetime('now') WHERE id = ?")
        .run(hashPassword(newPassword), acc.id);
      rawDb.prepare('DELETE FROM merchant_password_resets WHERE account_id = ?').run(acc.id);

      const token = signSession({ accountId: acc.id, merchantId: acc.merchant_id, exp: Date.now() + 7 * 24 * 3600 * 1000 });
      json(
        res,
        200,
        { success: true, email: acc.email, message: `Password updated! Logged in as ${acc.email}.` },
        { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${7 * 24 * 3600}` }
      );
      return true;
    }

    // 5. Merchant Logout
    if (req.method === 'POST' && pathname === '/api/public/merchants/logout') {
      json(res, 200, { success: true }, { 'Set-Cookie': `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
      return true;
    }

    // 6. Authenticated Merchant Dashboard Data
    if (req.method === 'GET' && pathname === '/api/merchant/me') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const cfg = getPlatformChargeConfig(rawDb);
      const feePercent = acc.fee_percent !== null && acc.fee_percent !== undefined ? Number(acc.fee_percent) : cfg.defaultFeePercent;
      const flatFeePaise = acc.flat_fee_paise !== null && acc.flat_fee_paise !== undefined ? Number(acc.flat_fee_paise) : cfg.defaultFlatFeePaise;

      const merchantRow = rawDb.prepare('SELECT webhook_url, webhook_secret FROM merchants WHERE id = ?').get(acc.merchant_id);
      const upiRow = rawDb.prepare('SELECT upi_id, payee_name FROM payment_receiving_accounts WHERE merchant_id = ? AND is_active = 1 LIMIT 1').get(acc.merchant_id);
      const txRows = rawDb.prepare(`
        SELECT id, order_id, amount_paise, status, customer_utr, metadata, created_at
        FROM payment_sessions
        WHERE merchant_id = ?
        ORDER BY created_at DESC
        LIMIT 50
      `).all(acc.merchant_id);

      let grossSuccessPaise = 0;
      let totalChargesPaise = 0;
      let successCount = 0;
      const SUCCESS_STATES = new Set(['PAID', 'COMPLETED', 'VERIFIED', 'SUCCESS', 'OBSERVED_SUCCESS', 'RECONCILED']);
      const transactions = txRows.map((t) => {
        const calc = computeChargePaise(Number(t.amount_paise || 0), feePercent, flatFeePaise);
        if (SUCCESS_STATES.has(t.status)) {
          grossSuccessPaise += calc.grossPaise;
          totalChargesPaise += calc.feePaise;
          successCount += 1;
        }
        let meta = {};
        try { meta = t.metadata ? JSON.parse(t.metadata) : {}; } catch {}
        return {
          id: t.id,
          orderId: t.order_id,
          amountInr: calc.grossPaise / 100,
          chargeInr: calc.feePaise / 100,
          netInr: calc.netPaise / 100,
          status: t.status,
          utr: t.customer_utr || meta.bankReferenceNumber || meta.utr || '-',
          customerName: meta.customerName || '-',
          createdAt: t.created_at,
          checkoutUrl: `${singleOrigin}/checkout/${t.id}`
        };
      });

      json(res, 200, {
        merchantId: acc.merchant_id,
        ownerName: acc.owner_name,
        businessName: acc.business_name,
        email: acc.email,
        mobile: acc.mobile,
        status: acc.status,
        apiKey: acc.api_key,
        webhookUrl: merchantRow?.webhook_url || '',
        webhookSecret: merchantRow?.webhook_secret || '',
        upiId: upiRow?.upi_id || acc.upi_id || '',
        payeeName: upiRow?.payee_name || acc.business_name,
        registrationFeePaidInr: Number(acc.registration_fee_paid_inr || 0),
        charges: {
          feePercent,
          flatFeeInr: flatFeePaise / 100
        },
        stats: {
          totalCount: txRows.length,
          successCount,
          grossInr: grossSuccessPaise / 100,
          chargesInr: totalChargesPaise / 100,
          netInr: Math.max(0, grossSuccessPaise - totalChargesPaise) / 100
        },
        transactions
      });
      return true;
    }

    // 7. Authenticated Merchant Settings Update
    if (req.method === 'POST' && pathname === '/api/merchant/settings') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const body = await readJsonBody(req);
      const upiId = String(body.upiId || '').trim();
      const payeeName = String(body.payeeName || acc.business_name).trim();
      const webhookUrl = String(body.webhookUrl || '').trim();

      if (upiId && !isValidVpa(upiId)) {
        json(res, 400, { error: 'Invalid UPI ID format (e.g. name@bank).' });
        return true;
      }
      if (webhookUrl) {
        const check = validateOutboundWebhookUrl(webhookUrl);
        if (!check.valid) {
          json(res, 400, { error: check.error });
          return true;
        }
      }

      rawDb.prepare('UPDATE merchants SET webhook_url = ?, updated_at = datetime(\'now\') WHERE id = ?')
        .run(webhookUrl || null, acc.merchant_id);

      if (upiId) {
        const existingUpi = rawDb.prepare('SELECT id FROM payment_receiving_accounts WHERE merchant_id = ? AND is_active = 1').get(acc.merchant_id);
        if (existingUpi) {
          rawDb.prepare('UPDATE payment_receiving_accounts SET upi_id = ?, payee_name = ?, updated_at = datetime(\'now\') WHERE id = ?')
            .run(upiId, payeeName, existingUpi.id);
        } else {
          rawDb.prepare(`
            INSERT INTO payment_receiving_accounts (id, merchant_id, upi_id, payee_name, is_merchant_enabled, is_active, is_slot_busy)
            VALUES (?, ?, ?, ?, 1, 1, 0)
          `).run(crypto.randomUUID(), acc.merchant_id, upiId, payeeName);
        }
        rawDb.prepare('UPDATE merchant_accounts SET upi_id = ?, updated_at = datetime(\'now\') WHERE id = ?').run(upiId, acc.id);
      }

      json(res, 200, { success: true });
      return true;
    }

    // 7c. Authenticated Merchant Test Webhook
    if (req.method === 'POST' && pathname === '/api/merchant/test-webhook') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const mRow = rawDb.prepare('SELECT webhook_url, webhook_secret FROM merchants WHERE id = ?').get(acc.merchant_id);
      const url = String(mRow?.webhook_url || '').trim();
      if (!url) {
        json(res, 400, { error: 'Save a valid HTTPS Webhook URL first.' });
        return true;
      }
      const check = validateOutboundWebhookUrl(url);
      if (!check.valid) {
        json(res, 400, { error: check.error });
        return true;
      }
      const payload = JSON.stringify({
        event: 'payment.test',
        merchantId: acc.merchant_id,
        orderId: 'TEST-' + Date.now(),
        amount: '100.00',
        status: 'SUCCESS',
        utr: 'TEST1234567890',
        timestamp: new Date().toISOString()
      });
      const sig = crypto.createHmac('sha256', String(mRow?.webhook_secret || '')).update(payload).digest('hex');
      try {
        const wRes = await fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Gateway-Signature': sig
          },
          body: payload,
          signal: AbortSignal.timeout(8000)
        });
        json(res, 200, { success: wRes.ok, httpStatus: wRes.status, message: `Webhook server responded with HTTP ${wRes.status}.` });
      } catch (err) {
        json(res, 502, { error: `Webhook delivery failed: ${err.message}` });
      }
      return true;
    }

    // 7b. Authenticated Merchant Observers (SMS & Gmail)
    if (req.method === 'GET' && pathname === '/api/merchant/observers') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      try {
        const smsDevices = rawDb.prepare(`
          SELECT id, device_name, device_model, is_active, last_heartbeat_at, last_observation_at, created_at
          FROM android_devices
          WHERE merchant_id = ? AND is_active = 1
          ORDER BY created_at DESC
        `).all(acc.merchant_id).map((d) => {
          const hb = d.last_heartbeat_at ? String(d.last_heartbeat_at) : '';
          const hbTime = hb ? new Date(hb.endsWith('Z') ? hb : (hb + 'Z')).getTime() : 0;
          return {
            id: d.id,
            deviceName: d.device_name || 'Android Device',
            deviceModel: d.device_model || 'Android',
            lastHeartbeatAt: d.last_heartbeat_at || null,
            lastObservationAt: d.last_observation_at || null,
            online: Boolean(hbTime && Number.isFinite(hbTime) && (Date.now() - hbTime < 300000))
          };
        });

        const upiRow = rawDb.prepare('SELECT id FROM payment_receiving_accounts WHERE merchant_id = ? AND is_active = 1 LIMIT 1').get(acc.merchant_id);
        const mRow = rawDb.prepare('SELECT branding_json FROM merchants WHERE id = ?').get(acc.merchant_id);
        const defRow = rawDb.prepare("SELECT branding_json FROM merchants WHERE id = '00000000-0000-0000-0000-000000000001'").get();
        let branding = {};
        let defBranding = {};
        try { branding = mRow?.branding_json ? JSON.parse(mRow.branding_json) : {}; } catch {}
        try { defBranding = defRow?.branding_json ? JSON.parse(defRow.branding_json) : {}; } catch {}
        const gCfg = branding.gmailConfig || {};
        const pGCfg = defBranding.gmailConfig || {};

        const pairQrPayload = JSON.stringify({
          type: 'YOUPI_SMS_GATEWAY_PAIR',
          version: 'v1',
          serverUrl: singleOrigin,
          enrollmentToken: acc.api_key,
          merchantId: acc.merchant_id,
          expiresAt: Date.now() + 15 * 60 * 1000
        });
        const qrSvg = generateQrSvg(pairQrPayload, 190);

        json(res, 200, {
          merchantId: acc.merchant_id,
          receivingAccountId: upiRow?.id || '',
          sms: {
            devices: smsDevices,
            serverUrl: singleOrigin,
            enrollmentToken: acc.api_key,
            qrSvg,
            ingestUrl: `${singleOrigin}/api/v1/pollers/android/events`,
            heartbeatUrl: `${singleOrigin}/api/v1/pollers/android/heartbeat`,
            pairUrl: `${singleOrigin}/api/v1/pollers/android/pair`
          },
          gmail: {
            connected: Boolean(gCfg.refreshToken),
            connectedEmail: gCfg.connectedEmail || '',
            status: gCfg.refreshToken ? (gCfg.status || 'CONNECTED') : 'DISCONNECTED',
            lastTestedAt: gCfg.lastTestedAt || null,
            oauthAvailable: Boolean(pGCfg.clientId && pGCfg.clientSecret),
            webhookIngestUrl: `${singleOrigin}/api/v1/pollers/events`
          }
        });
      } catch (err) {
        console.error('[MerchantObserversError]', err);
        json(res, 500, { error: err?.message || 'Failed to load observers' });
      }
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/merchant/observers/sms/pair') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const body = await readJsonBody(req);
      if (body.action === 'disconnect' && body.deviceId) {
        rawDb.prepare('UPDATE android_devices SET is_active = 0 WHERE id = ? AND merchant_id = ?')
          .run(String(body.deviceId).trim(), acc.merchant_id);
        json(res, 200, { success: true });
        return true;
      }
      const deviceId = 'and_' + crypto.randomUUID();
      const signingKey = crypto.randomBytes(32).toString('hex');
      const deviceName = String(body.deviceName || 'Merchant Android').trim().slice(0, 80);
      const deviceModel = String(body.deviceModel || 'Android').trim().slice(0, 80);
      rawDb.prepare(`
        INSERT INTO android_devices (id, merchant_id, device_name, device_model, signing_key_hash, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, 1, datetime('now'))
      `).run(deviceId, acc.merchant_id, deviceName, deviceModel, signingKey);

      json(res, 200, {
        success: true,
        deviceId,
        signingKey,
        merchantId: acc.merchant_id,
        ingestUrl: `${singleOrigin}/api/v1/pollers/android/events`,
        heartbeatUrl: `${singleOrigin}/api/v1/pollers/android/heartbeat`
      });
      return true;
    }

    if (req.method === 'POST' && pathname === '/api/merchant/observers/gmail') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const body = await readJsonBody(req);
      if (body.action === 'disconnect') {
        const mRow = rawDb.prepare('SELECT branding_json FROM merchants WHERE id = ?').get(acc.merchant_id);
        let branding = {};
        try { branding = mRow?.branding_json ? JSON.parse(mRow.branding_json) : {}; } catch {}
        delete branding.gmailConfig;
        rawDb.prepare('UPDATE merchants SET branding_json = ?, updated_at = datetime(\'now\') WHERE id = ?')
          .run(JSON.stringify(branding), acc.merchant_id);
        json(res, 200, { success: true });
        return true;
      }

      if (body.action === 'get_oauth_url') {
        const defRow = rawDb.prepare("SELECT branding_json FROM merchants WHERE id = '00000000-0000-0000-0000-000000000001'").get();
        let defBranding = {};
        try { defBranding = defRow?.branding_json ? JSON.parse(defRow.branding_json) : {}; } catch {}
        const clientId = defBranding?.gmailConfig?.clientId || process.env.GMAIL_CLIENT_ID || '';
        const clientSecret = defBranding?.gmailConfig?.clientSecret || process.env.GMAIL_CLIENT_SECRET || '';
        if (!clientId || !clientSecret) {
          json(res, 400, { error: 'Platform Google OAuth Client ID/Secret is not configured yet.' });
          return true;
        }
        const redirectUri = process.env.GMAIL_REDIRECT_URI || `${singleOrigin}/oauth/callback`;
        const state = 'm_' + signSession({ merchantId: acc.merchant_id, exp: Date.now() + 10 * 60 * 1000 });
        const scope = encodeURIComponent('https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/userinfo.email');
        const authUrl = `https://accounts.google.com/o/oauth2/v2/auth?client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&scope=${scope}&access_type=offline&prompt=consent&include_granted_scopes=true&state=${encodeURIComponent(state)}`;
        json(res, 200, { authUrl });
        return true;
      }

      json(res, 400, { error: 'Unsupported action' });
      return true;
    }

    if (req.method === 'GET' && pathname === '/oauth/callback') {
      const url = new URL(req.url, singleOrigin);
      const rawState = String(url.searchParams.get('state') || '');
      const code = url.searchParams.get('code');
      const oauthErr = url.searchParams.get('error');
      const parsed = rawState.startsWith('m_') ? verifySession(rawState.slice(2)) : null;
      if (!parsed?.merchantId) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h2>Invalid or expired merchant OAuth state.</h2><p>Please retry from your Merchant Dashboard.</p>');
        return true;
      }
      if (oauthErr || !code) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<h2>Google OAuth Error</h2><p>${String(oauthErr || 'Missing authorization code').replace(/[&<>]/g, '')}</p>`);
        return true;
      }
      const defRow = rawDb.prepare("SELECT branding_json FROM merchants WHERE id = '00000000-0000-0000-0000-000000000001'").get();
      let defBranding = {};
      try { defBranding = defRow?.branding_json ? JSON.parse(defRow.branding_json) : {}; } catch {}
      const clientId = defBranding?.gmailConfig?.clientId || process.env.GMAIL_CLIENT_ID || '';
      const clientSecret = defBranding?.gmailConfig?.clientSecret || process.env.GMAIL_CLIENT_SECRET || '';
      const redirectUri = process.env.GMAIL_REDIRECT_URI || `${singleOrigin}/oauth/callback`;
      try {
        const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            code,
            client_id: clientId,
            client_secret: clientSecret,
            redirect_uri: redirectUri,
            grant_type: 'authorization_code'
          })
        });
        const tokenData = await tokenRes.json();
        if (!tokenData.refresh_token && !tokenData.access_token) {
          throw new Error(tokenData.error_description || tokenData.error || 'Token exchange failed');
        }
        let userEmail = '';
        try {
          const uRes = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
            headers: { Authorization: `Bearer ${tokenData.access_token}` }
          });
          if (uRes.ok) userEmail = (await uRes.json()).email || '';
        } catch {}

        const mRow = rawDb.prepare('SELECT branding_json FROM merchants WHERE id = ?').get(parsed.merchantId);
        let branding = {};
        try { branding = mRow?.branding_json ? JSON.parse(mRow.branding_json) : {}; } catch {}
        branding.gmailConfig = {
          ...(branding.gmailConfig || {}),
          clientId,
          clientSecret,
          refreshToken: tokenData.refresh_token || branding?.gmailConfig?.refreshToken || '',
          accessToken: tokenData.access_token || '',
          connectedEmail: userEmail,
          status: 'CONNECTED',
          lastTestedAt: new Date().toISOString()
        };
        rawDb.prepare('UPDATE merchants SET branding_json = ?, updated_at = datetime(\'now\') WHERE id = ?')
          .run(JSON.stringify(branding), parsed.merchantId);

        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...SEC_HEADERS });
        res.end(`<!DOCTYPE html><html><body style="font-family:sans-serif;background:#0b1120;color:#f8fafc;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center;"><div><h2>Gmail Connected!</h2><p>${escapeHtml(userEmail)}</p><script>try{if(window.opener){window.opener.postMessage({type:'MERCHANT_GMAIL_CONNECTED',email:${JSON.stringify(userEmail)}},window.location.origin);}}catch{}setTimeout(()=>window.close(),1200);</script></div></body></html>`);
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<h2>Gmail OAuth Failed</h2><p>${String(err.message).replace(/[&<>]/g, '')}</p>`);
      }
      return true;
    }

    // 8. Authenticated Merchant Payment Session Creator
    if (req.method === 'POST' && pathname === '/api/merchant/create-payment') {
      const acc = getAuthenticatedMerchant(req);
      if (!acc) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      if (acc.status !== 'ACTIVE') {
        json(res, 403, { error: `Merchant account is ${acc.status}. Contact admin.` });
        return true;
      }
      const body = await readJsonBody(req);
      const amountInr = Number(body.amountInr || 0);
      if (!Number.isFinite(amountInr) || amountInr < 1) {
        json(res, 400, { error: 'Amount must be at least ₹1.' });
        return true;
      }

      const cfg = getPlatformChargeConfig(rawDb);
      const feePercent = acc.fee_percent !== null && acc.fee_percent !== undefined ? Number(acc.fee_percent) : cfg.defaultFeePercent;
      const flatFeePaise = acc.flat_fee_paise !== null && acc.flat_fee_paise !== undefined ? Number(acc.flat_fee_paise) : cfg.defaultFlatFeePaise;
      const calc = computeChargePaise(Math.round(amountInr * 100), feePercent, flatFeePaise);

      const payload = JSON.stringify({
        merchantId: acc.merchant_id,
        amount: amountInr,
        currency: 'INR',
        method: body.method || 'MANUAL_UPI',
        orderId: body.orderId || `ORD-${Date.now()}`,
        customerName: body.customerName || 'Customer',
        customerMobile: body.customerMobile || '9999999999'
      });

      const { EventEmitter } = await import('node:events');
      const { Readable } = await import('node:stream');
      const fakeReq = Readable.from([Buffer.from(payload)]);
      fakeReq.method = 'POST';
      fakeReq.url = '/api/v1/payments';
      fakeReq.headers = {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(payload)),
        'x-merchant-id': acc.merchant_id,
        'x-merchant-key': acc.api_key,
        host: singleOrigin.replace(/^https?:\/\//, '')
      };
      fakeReq.socket = { remoteAddress: '127.0.0.1' };

      const chunks = [];
      let statusCode = 200;
      const fakeRes = new EventEmitter();
      fakeRes.setHeader = () => {};
      fakeRes.getHeader = () => undefined;
      fakeRes.writeHead = (code) => { statusCode = code; };
      fakeRes.write = (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      fakeRes.end = (c) => {
        if (c) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsed = {};
        try { parsed = JSON.parse(raw); } catch {}
        if (statusCode >= 400) {
          json(res, statusCode, parsed);
        } else {
          json(res, 200, {
            ...parsed,
            charges: {
              feePercent,
              flatFeeInr: flatFeePaise / 100,
              grossInr: calc.grossPaise / 100,
              feeInr: calc.feePaise / 100,
              netInr: calc.netPaise / 100
            }
          });
        }
      };

      paymentRawServer.emit('request', fakeReq, fakeRes);
      return true;
    }

    // 9. Super Admin: Get One-Time Fee Config, Pending Registrations & Active Merchants
    if (req.method === 'GET' && pathname === '/api/v1/admin/platform-charges') {
      if (!isAdminAuthorized(req)) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const config = getPlatformChargeConfig(rawDb);
      const pendingRegistrations = rawDb.prepare(`
        SELECT id, owner_name, business_name, email, mobile, upi_id, amount_inr, platform_upi_id, utr, status, created_at
        FROM merchant_registrations
        WHERE status IN ('PAYMENT_SUBMITTED', 'AWAITING_PAYMENT')
        ORDER BY created_at DESC
      `).all().map((r) => ({
        id: r.id,
        ownerName: r.owner_name,
        businessName: r.business_name,
        email: r.email,
        mobile: r.mobile,
        upiId: r.upi_id || '',
        amountInr: r.amount_inr,
        platformUpiId: r.platform_upi_id,
        utr: r.utr || '',
        status: r.status,
        createdAt: r.created_at
      }));

      const accounts = rawDb.prepare('SELECT * FROM merchant_accounts ORDER BY created_at DESC').all();
      let totalRegistrationRevenueInr = 0;
      const merchants = accounts.map((a) => {
        totalRegistrationRevenueInr += Number(a.registration_fee_paid_inr || 0);
        const paidRows = rawDb.prepare(`
          SELECT amount_paise FROM payment_sessions
          WHERE merchant_id = ? AND status IN ('PAID', 'COMPLETED', 'VERIFIED')
        `).all(a.merchant_id);
        let grossPaise = 0;
        for (const r of paidRows) grossPaise += Number(r.amount_paise || 0);
        return {
          id: a.id,
          merchantId: a.merchant_id,
          ownerName: a.owner_name,
          businessName: a.business_name,
          email: a.email,
          mobile: a.mobile,
          upiId: a.upi_id || '',
          status: a.status,
          registrationFeePaidInr: Number(a.registration_fee_paid_inr || 0),
          registrationUtr: a.registration_utr || '-',
          paidCount: paidRows.length,
          grossInr: grossPaise / 100,
          createdAt: a.created_at
        };
      });

      json(res, 200, { config, pendingRegistrations, merchants, totalRegistrationRevenueInr });
      return true;
    }

    // 10. Super Admin: Update Fee Config, Approve/Reject Registrations, or Manage/Delete Merchants
    if (req.method === 'POST' && pathname === '/api/v1/admin/platform-charges') {
      if (!isAdminAuthorized(req)) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const body = await readJsonBody(req);

      if (body.action === 'approve_registration' && body.registrationId) {
        const reg = rawDb.prepare('SELECT * FROM merchant_registrations WHERE id = ?').get(body.registrationId);
        if (!reg) {
          json(res, 404, { error: 'Registration not found' });
          return true;
        }
        if (reg.status === 'APPROVED') {
          json(res, 200, { success: true, merchantId: reg.merchant_id });
          return true;
        }
        const existingAcc = rawDb.prepare('SELECT id FROM merchant_accounts WHERE email = ?').get(reg.email);
        if (existingAcc) {
          json(res, 409, { error: 'Merchant email already exists' });
          return true;
        }
        const created = provisionMerchantFromRegistration(reg);
        json(res, 200, { success: true, merchantId: created.merchantId });
        return true;
      }

      if (body.action === 'reject_registration' && body.registrationId) {
        rawDb.prepare("UPDATE merchant_registrations SET status = 'REJECTED', updated_at = datetime('now') WHERE id = ?")
          .run(body.registrationId);
        json(res, 200, { success: true });
        return true;
      }

      if (body.merchantId && body.action === 'delete') {
        const acc = rawDb.prepare('SELECT * FROM merchant_accounts WHERE merchant_id = ?').get(body.merchantId);
        if (!acc) {
          json(res, 404, { error: 'Merchant not found' });
          return true;
        }
        rawDb.exec('BEGIN');
        try {
          rawDb.prepare('DELETE FROM payment_sessions WHERE merchant_id = ?').run(body.merchantId);
          rawDb.prepare('DELETE FROM payment_receiving_accounts WHERE merchant_id = ?').run(body.merchantId);
          rawDb.prepare('DELETE FROM merchant_registrations WHERE merchant_id = ?').run(body.merchantId);
          rawDb.prepare('DELETE FROM merchant_accounts WHERE merchant_id = ?').run(body.merchantId);
          rawDb.prepare('DELETE FROM merchants WHERE id = ?').run(body.merchantId);
          rawDb.exec('COMMIT');
        } catch (delErr) {
          try { rawDb.exec('ROLLBACK'); } catch {}
          throw delErr;
        }
        json(res, 200, { success: true, deletedMerchantId: body.merchantId });
        return true;
      }

      if (body.merchantId) {
        const acc = rawDb.prepare('SELECT * FROM merchant_accounts WHERE merchant_id = ?').get(body.merchantId);
        if (!acc) {
          json(res, 404, { error: 'Merchant not found' });
          return true;
        }
        const status = body.status ? String(body.status).toUpperCase() : acc.status;
        rawDb.prepare("UPDATE merchant_accounts SET status = ?, updated_at = datetime('now') WHERE merchant_id = ?")
          .run(status, body.merchantId);
        json(res, 200, { success: true });
        return true;
      }

      if (body.registrationFeeInr !== undefined) {
        const fee = Math.max(1, Number(body.registrationFeeInr));
        rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('registration_fee_inr', ?, datetime('now'))")
          .run(String(fee));
      }
      if (body.platformUpiId !== undefined) {
        const upi = String(body.platformUpiId || '').trim();
        if (!isValidVpa(upi)) {
          json(res, 400, { error: 'Invalid Platform UPI ID' });
          return true;
        }
        rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('platform_upi_id', ?, datetime('now'))")
          .run(upi);
      }
      if (body.openwaApiUrl !== undefined) {
        rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('openwa_api_url', ?, datetime('now'))")
          .run(String(body.openwaApiUrl || '').trim().replace(/\/+$/, ''));
      }
      if (body.openwaSessionId !== undefined) {
        rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('openwa_session_id', ?, datetime('now'))")
          .run(String(body.openwaSessionId || '').trim());
      }
      if (body.openwaApiKey !== undefined) {
        rawDb.prepare("INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES ('openwa_api_key', ?, datetime('now'))")
          .run(String(body.openwaApiKey || '').trim());
      }
      if (body.action === 'test_openwa' && body.testMobile) {
        const result = await sendViaOpenWa(rawDb, body.testMobile, `✅ ${brandName}: OpenWA WhatsApp OTP connection test successful!`);
        json(res, result.success ? 200 : 502, result);
        return true;
      }

      json(res, 200, { success: true, config: getPlatformChargeConfig(rawDb) });
      return true;
    }

    return false;
  };
}
