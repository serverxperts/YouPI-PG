import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isValidVpa, validateOutboundWebhookUrl } from '../packages/common/src/index.js';
import { hashApiKey } from '../packages/db/src/repositories/merchant.repository.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const COOKIE_NAME = 'aradhya_merchant_session';

function getSessionSecret() {
  return process.env.JWT_SECRET || process.env.ENCRYPTION_MASTER_KEY || 'aradhya-pay-fallback-secret';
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

function json(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...extraHeaders });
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
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  const defaults = [
    ['default_fee_percent', '1.5'],
    ['default_flat_fee_paise', '0'],
    ['auto_approve_merchants', 'true']
  ];
  const stmt = rawDb.prepare('INSERT OR IGNORE INTO platform_settings (key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) stmt.run(k, v);
}

export function getPlatformChargeConfig(db) {
  const rawDb = db.db || db;
  const rows = rawDb.prepare('SELECT key, value FROM platform_settings').all();
  const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return {
    defaultFeePercent: Number(map.default_fee_percent ?? 1.5),
    defaultFlatFeePaise: Number(map.default_flat_fee_paise ?? 0),
    defaultFlatFeeInr: Number(map.default_flat_fee_paise ?? 0) / 100,
    autoApproveMerchants: map.auto_approve_merchants !== 'false'
  };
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

export function createMerchantPortalHandler({ db, paymentRawServer, brandName, singleOrigin }) {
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

  return async function handleMerchantPortal(req, res, pathname) {
    // 1. HTML Pages: /register, /merchant, /merchant/login, /merchant/register
    if (
      req.method === 'GET' &&
      (pathname === '/register' ||
        pathname === '/merchant' ||
        pathname === '/merchant/login' ||
        pathname === '/merchant/register')
    ) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(portalHtml.replaceAll('{{BRAND_NAME}}', brandName));
      return true;
    }

    // Admin Charges & Merchants visual manager page
    if (req.method === 'GET' && pathname === '/admin/charges') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.end(chargesAdminHtml.replaceAll('{{BRAND_NAME}}', brandName));
      return true;
    }

    // 2. Public Pricing/Charges info
    if (req.method === 'GET' && pathname === '/api/public/charges') {
      const cfg = getPlatformChargeConfig(db);
      json(res, 200, {
        feePercent: cfg.defaultFeePercent,
        flatFeeInr: cfg.defaultFlatFeeInr,
        autoApproveMerchants: cfg.autoApproveMerchants
      });
      return true;
    }

    // 3. Merchant Self-Registration
    if (req.method === 'POST' && pathname === '/api/public/merchants/register') {
      const body = await readJsonBody(req);
      const ownerName = String(body.ownerName || '').trim();
      const businessName = String(body.businessName || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const mobile = String(body.mobile || '').trim();
      const password = String(body.password || '');
      const upiId = String(body.upiId || '').trim();

      if (!ownerName || !businessName || !email || !mobile || password.length < 6) {
        json(res, 400, { error: 'Please fill all fields (password min 6 chars).' });
        return true;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        json(res, 400, { error: 'Invalid email address.' });
        return true;
      }
      if (upiId && !isValidVpa(upiId)) {
        json(res, 400, { error: 'Invalid UPI ID format (e.g. name@bank).' });
        return true;
      }

      const existing = rawDb.prepare('SELECT id FROM merchant_accounts WHERE email = ?').get(email);
      if (existing) {
        json(res, 409, { error: 'Email is already registered. Please login.' });
        return true;
      }

      const cfg = getPlatformChargeConfig(db);
      const accountId = crypto.randomUUID();
      const merchantId = crypto.randomUUID();
      const apiKey = `ap_live_${crypto.randomBytes(20).toString('hex')}`;
      const apiKeyHash = hashApiKey(apiKey);
      const webhookSecret = crypto.randomBytes(32).toString('hex');
      const slugBase = businessName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'merchant';
      const slug = `${slugBase}-${crypto.randomBytes(3).toString('hex')}`;
      const status = cfg.autoApproveMerchants ? 'ACTIVE' : 'PENDING';
      const branding = JSON.stringify({
        appName: businessName,
        primaryColor: '#0ea5e9',
        envMode: 'production',
        customDomain: singleOrigin
      });

      rawDb.exec('BEGIN');
      try {
        rawDb.prepare(`
          INSERT INTO merchants (id, business_name, slug, contact_email, contact_phone, webhook_url, webhook_secret, api_key_hash, branding)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(merchantId, businessName, slug, email, mobile, null, webhookSecret, apiKeyHash, branding);

        if (upiId) {
          rawDb.prepare(`
            INSERT INTO payment_receiving_accounts (id, merchant_id, upi_id, payee_name, is_merchant_enabled, is_active, is_slot_busy)
            VALUES (?, ?, ?, ?, 1, 1, 0)
          `).run(crypto.randomUUID(), merchantId, upiId, businessName);
        }

        rawDb.prepare(`
          INSERT INTO merchant_accounts (id, merchant_id, owner_name, business_name, email, mobile, password_hash, api_key, status, upi_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(accountId, merchantId, ownerName, businessName, email, mobile, hashPassword(password), apiKey, status, upiId || null);
        rawDb.exec('COMMIT');
      } catch (txErr) {
        try { rawDb.exec('ROLLBACK'); } catch {}
        throw txErr;
      }

      const token = signSession({ accountId, merchantId, exp: Date.now() + 7 * 24 * 3600 * 1000 });
      json(
        res,
        201,
        { success: true, merchantId, apiKey, status, businessName },
        { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=${7 * 24 * 3600}` }
      );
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
      const cfg = getPlatformChargeConfig(db);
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
      const transactions = txRows.map((t) => {
        const calc = computeChargePaise(Number(t.amount_paise || 0), feePercent, flatFeePaise);
        if (t.status === 'PAID' || t.status === 'COMPLETED' || t.status === 'VERIFIED') {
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
          utr: t.customer_utr || '-',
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
        charges: {
          feePercent,
          flatFeeInr: flatFeePaise / 100,
          isCustomRate: acc.fee_percent !== null || acc.flat_fee_paise !== null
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

    // 7. Authenticated Merchant Settings Update (UPI ID & Webhook)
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

    // 8. Authenticated Merchant Payment Session Creator (proxies internally to paymentRawServer)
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

      const cfg = getPlatformChargeConfig(db);
      const feePercent = acc.fee_percent !== null && acc.fee_percent !== undefined ? Number(acc.fee_percent) : cfg.defaultFeePercent;
      const flatFeePaise = acc.flat_fee_paise !== null && acc.flat_fee_paise !== undefined ? Number(acc.flat_fee_paise) : cfg.defaultFlatFeePaise;
      const calc = computeChargePaise(Math.round(amountInr * 100), feePercent, flatFeePaise);

      // Call internal payment-api route via loopback-free internal request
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

    // 9. Super Admin: Get Platform Charges & All Registered Merchants
    if (req.method === 'GET' && pathname === '/api/v1/admin/platform-charges') {
      if (!isAdminAuthorized(req)) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const config = getPlatformChargeConfig(db);
      const accounts = rawDb.prepare('SELECT * FROM merchant_accounts ORDER BY created_at DESC').all();
      const merchants = accounts.map((a) => {
        const feePercent = a.fee_percent !== null && a.fee_percent !== undefined ? Number(a.fee_percent) : config.defaultFeePercent;
        const flatFeePaise = a.flat_fee_paise !== null && a.flat_fee_paise !== undefined ? Number(a.flat_fee_paise) : config.defaultFlatFeePaise;
        const paidRows = rawDb.prepare(`
          SELECT amount_paise FROM payment_sessions
          WHERE merchant_id = ? AND status IN ('PAID', 'COMPLETED', 'VERIFIED')
        `).all(a.merchant_id);
        let grossPaise = 0;
        let feePaise = 0;
        for (const r of paidRows) {
          const c = computeChargePaise(Number(r.amount_paise || 0), feePercent, flatFeePaise);
          grossPaise += c.grossPaise;
          feePaise += c.feePaise;
        }
        return {
          id: a.id,
          merchantId: a.merchant_id,
          ownerName: a.owner_name,
          businessName: a.business_name,
          email: a.email,
          mobile: a.mobile,
          upiId: a.upi_id || '',
          status: a.status,
          customFeePercent: a.fee_percent,
          customFlatFeeInr: a.flat_fee_paise !== null && a.flat_fee_paise !== undefined ? Number(a.flat_fee_paise) / 100 : null,
          effectiveFeePercent: feePercent,
          effectiveFlatFeeInr: flatFeePaise / 100,
          paidCount: paidRows.length,
          grossInr: grossPaise / 100,
          chargesEarnedInr: feePaise / 100,
          createdAt: a.created_at
        };
      });
      json(res, 200, { config, merchants });
      return true;
    }

    // 10. Super Admin: Update Global Platform Charges or Per-Merchant Charges/Status
    if (req.method === 'POST' && pathname === '/api/v1/admin/platform-charges') {
      if (!isAdminAuthorized(req)) {
        json(res, 401, { error: 'Unauthorized' });
        return true;
      }
      const body = await readJsonBody(req);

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
        const feePercent = body.customFeePercent === '' || body.customFeePercent === null || body.customFeePercent === undefined
          ? null
          : Math.max(0, Math.min(50, Number(body.customFeePercent)));
        const flatFeePaise = body.customFlatFeeInr === '' || body.customFlatFeeInr === null || body.customFlatFeeInr === undefined
          ? null
          : Math.max(0, Math.round(Number(body.customFlatFeeInr) * 100));
        const status = body.status ? String(body.status).toUpperCase() : acc.status;
        rawDb.prepare(`
          UPDATE merchant_accounts
          SET fee_percent = ?, flat_fee_paise = ?, status = ?, updated_at = datetime('now')
          WHERE merchant_id = ?
        `).run(feePercent, flatFeePaise, status, body.merchantId);
        json(res, 200, { success: true });
        return true;
      }

      if (body.defaultFeePercent !== undefined) {
        const val = Math.max(0, Math.min(50, Number(body.defaultFeePercent)));
        rawDb.prepare('INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES (?, ?, datetime(\'now\'))')
          .run('default_fee_percent', String(val));
      }
      if (body.defaultFlatFeeInr !== undefined) {
        const paise = Math.max(0, Math.round(Number(body.defaultFlatFeeInr) * 100));
        rawDb.prepare('INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES (?, ?, datetime(\'now\'))')
          .run('default_flat_fee_paise', String(paise));
      }
      if (body.autoApproveMerchants !== undefined) {
        rawDb.prepare('INSERT OR REPLACE INTO platform_settings (key, value, updated_at) VALUES (?, ?, datetime(\'now\'))')
          .run('auto_approve_merchants', body.autoApproveMerchants ? 'true' : 'false');
      }

      json(res, 200, { success: true, config: getPlatformChargeConfig(db) });
      return true;
    }

    return false;
  };
}
