import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getDatabase, ensureDatabaseInitialized, runMigrations } from '../packages/db/src/index.js';
import { createPaymentApp } from '../apps/payment-api/src/index.js';
import { CheckoutServer } from '../apps/checkout-portal/src/server.js';
import { AdminServer } from '../apps/merchant-admin/src/server.js';
import { GmailObserverServer } from '../apps/gmail-observer/src/server.js';
import { GmailPoller } from '../apps/gmail-observer/src/gmail-poller.js';
import { isAdminRequest } from '../apps/payment-api/src/auth-guard.js';
import { createMerchantPortalHandler, sendViaOpenWa } from './merchant-portal.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

try {
  const rootEnv = path.resolve(rootDir, '.env');
  if (fs.existsSync(rootEnv) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(rootEnv);
  }
} catch {}

// Persist SQLite database outside Hostinger's ephemeral hbuilds/versions/<uuid>/nodejs folder
// so merchants, UPI settings, API keys, and transactions survive every redeployment.
function resolvePersistentDataDir() {
  const normalized = rootDir.replace(/\\/g, '/');
  const hbuildsIdx = normalized.indexOf('/hbuilds/versions/');
  if (hbuildsIdx !== -1) {
    const domainRoot = normalized.slice(0, hbuildsIdx);
    return path.join(domainRoot, 'youpi-data');
  }
  return path.join(rootDir, 'data');
}

const dataDir = resolvePersistentDataDir();
fs.mkdirSync(dataDir, { recursive: true });

// Production-safe runtime configuration
process.env.DEFAULT_APP_NAME = (process.env.DEFAULT_APP_NAME || '').trim() || 'Aradhya Pay';
process.env.YOUPI_SINGLE_ORIGIN_URL = (process.env.YOUPI_SINGLE_ORIGIN_URL || '').trim() || 'https://upi.aradhyaerp.in';
process.env.CHECKOUT_PUBLIC_URL = (process.env.CHECKOUT_PUBLIC_URL || '').trim() || process.env.YOUPI_SINGLE_ORIGIN_URL;
process.env.PUBLIC_APP_URL = (process.env.PUBLIC_APP_URL || '').trim() || process.env.YOUPI_SINGLE_ORIGIN_URL;
process.env.GMAIL_REDIRECT_URI = (process.env.GMAIL_REDIRECT_URI || '').trim() || 'https://upi.aradhyaerp.in/oauth/callback';
process.env.NODE_ENV = 'production';
process.env.YOUPI_MODE = 'production';
process.env.YOUPI_ALLOW_DEV_TOOLS = 'false';
process.env.YOUPI_EXPOSE_DEV_OTP = 'false';
process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS || 'false';
process.env.YOUPI_ENFORCE_OBSERVER_HEALTH = process.env.YOUPI_ENFORCE_OBSERVER_HEALTH || 'false';
{
  const cur = String(process.env.YOUPI_ALLOWED_RETURN_ORIGINS || '').split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  for (const orig of [process.env.YOUPI_SINGLE_ORIGIN_URL, 'https://whatsmsg.in']) {
    if (orig && !cur.includes(orig)) cur.push(orig);
  }
  process.env.YOUPI_ALLOWED_RETURN_ORIGINS = cur.join(',');
}
process.env.USE_SQLITE_FALLBACK = 'true';
process.env.SQLITE_DB_PATH = process.env.SQLITE_DB_PATH || path.join(dataDir, 'youpi_pg.sqlite');
if (process.env.ADMIN_API_TOKEN && !process.env.OBSERVER_API_TOKEN) {
  process.env.OBSERVER_API_TOKEN = process.env.ADMIN_API_TOKEN;
}

const BRAND_NAME = process.env.DEFAULT_APP_NAME;
const PUBLIC_PORT = Number(process.env.PORT || 3000);

// Initialize shared SQLite DB with WAL mode + busy_timeout for multi-worker safety
const db = getDatabase();
const rawDb = db.db || db;
try {
  rawDb.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
} catch {}
ensureDatabaseInitialized(db);
runMigrations(db);

// Ensure default merchant uses Aradhya Pay branding and has no demo localhost webhook URL
try {
  const row = rawDb.prepare('SELECT id, business_name, webhook_url, branding FROM merchants LIMIT 1').get();
  if (row) {
    let branding = {};
    try { branding = row.branding ? JSON.parse(row.branding) : {}; } catch {}
    let changed = false;
    if (!branding.appName || /youpi/i.test(branding.appName)) {
      branding.appName = BRAND_NAME;
      changed = true;
    }
    const nextBusinessName = (!row.business_name || /youpi/i.test(row.business_name)) ? BRAND_NAME : row.business_name;
    const nextWebhookUrl = (row.webhook_url && /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(row.webhook_url))
      ? ''
      : row.webhook_url;
    if (changed || nextBusinessName !== row.business_name || nextWebhookUrl !== row.webhook_url) {
      rawDb.prepare('UPDATE merchants SET business_name = ?, webhook_url = ?, branding = ? WHERE id = ?')
        .run(nextBusinessName, nextWebhookUrl, JSON.stringify(branding), row.id);
    }
    // Replace demo merchant@upi with configured platform UPI ID
    const demoUpi = rawDb.prepare("SELECT id FROM payment_receiving_accounts WHERE merchant_id = ? AND upi_id = 'merchant@upi'").get(row.id);
    if (demoUpi) {
      rawDb.prepare("UPDATE payment_receiving_accounts SET upi_id = '6201567570@cnrb', payee_name = ? WHERE id = ?")
        .run(BRAND_NAME, demoUpi.id);
    }
  }
} catch {}

const paymentApp = createPaymentApp(db);
const paymentRawServer = paymentApp.rawServer;
// Route WhatsApp OTP & messages through OpenWA (whatsmsg.in) configured in Admin Dashboard
const berryService = paymentApp.context?.whatsappBerryService || paymentApp.whatsappBerryService;
if (berryService) {
  const originalSend = berryService.sendMessage.bind(berryService);
  berryService.sendMessage = async (to, message) => {
    try {
      const res = await sendViaOpenWa(rawDb, to, message);
      if (res?.success) return res;
    } catch {}
    return originalSend(to, message);
  };
}
const checkoutRawServer = new CheckoutServer().createServer();
const adminRawServer = new AdminServer({ db }).createServer();
const defaultReceivingAcc = rawDb.prepare("SELECT id FROM payment_receiving_accounts WHERE merchant_id = '00000000-0000-0000-0000-000000000001' AND is_active = 1 LIMIT 1").get();
if (defaultReceivingAcc?.id && !process.env.RECEIVING_ACCOUNT_ID) {
  process.env.RECEIVING_ACCOUNT_ID = defaultReceivingAcc.id;
}
const gmailPoller = new GmailPoller({
  receivingAccountId: process.env.RECEIVING_ACCOUNT_ID || '00000000-0000-0000-0000-000000000002',
  apiBaseUrl: process.env.YOUPI_SINGLE_ORIGIN_URL
});
if (paymentApp.context) {
  paymentApp.context.gmailPoller = gmailPoller;
}
process.env.GMAIL_OBSERVER_URL = process.env.GMAIL_OBSERVER_URL || process.env.YOUPI_SINGLE_ORIGIN_URL;
const gmailRawServer = new GmailObserverServer({ poller: gmailPoller }).createServer();
setTimeout(() => {
  gmailPoller.startBootLifecycle().catch(() => {});
}, 300);

// Per-merchant background Gmail poller for merchants who connected Gmail in /merchant
const merchantGmailPollers = new Map();
async function syncAndPollMerchantGmails() {
  try {
    const rows = rawDb.prepare(`
      SELECT m.id AS merchant_id, m.branding, pra.id AS receiving_account_id
      FROM merchants m
      JOIN payment_receiving_accounts pra ON pra.merchant_id = m.id AND pra.is_active = 1
      WHERE m.id != '00000000-0000-0000-0000-000000000001'
        AND m.branding LIKE '%refreshToken%'
    `).all();
    for (const r of rows) {
      let b = {};
      try { b = r.branding ? JSON.parse(r.branding) : {}; } catch {}
      const g = b?.gmailConfig;
      if (!g?.refreshToken || !g?.clientId || !g?.clientSecret) continue;
      let poller = merchantGmailPollers.get(r.merchant_id);
      if (!poller) {
        poller = new GmailPoller({
          receivingAccountId: r.receiving_account_id,
          apiBaseUrl: process.env.YOUPI_SINGLE_ORIGIN_URL
        });
        poller.setCredentials(g);
        merchantGmailPollers.set(r.merchant_id, poller);
      } else {
        poller.receivingAccountId = r.receiving_account_id;
        if (poller.credentials?.refreshToken !== g.refreshToken) {
          poller.setCredentials(g);
        }
      }
      if (poller.lifecycleState !== 'ACTIVE' || !poller.isRunning) {
        await poller.startBootLifecycle().catch(() => {});
      }
      await poller.pollCycle().catch(() => {});
    }
  } catch {}
}
setInterval(syncAndPollMerchantGmails, 15000);
setTimeout(syncAndPollMerchantGmails, 4000);
const handleMerchantPortal = createMerchantPortalHandler({
  db,
  paymentRawServer,
  gmailPoller,
  brandName: BRAND_NAME,
  singleOrigin: process.env.YOUPI_SINGLE_ORIGIN_URL
});

const landingHtml = fs.readFileSync(path.join(__dirname, 'landing.html'), 'utf8');
const brandIconPath = path.join(__dirname, 'aradhya-pay-icon.png');
const brandIconBuf = fs.existsSync(brandIconPath) ? fs.readFileSync(brandIconPath) : null;

// IMPORTANT: LiteSpeed lsnode.js intercepts the single .listen() call in the process.
const gateway = http.createServer(async (req, res) => {
  try {
    const rawUrl = req.url || '/';
    const pathname = rawUrl.split('?')[0];

    if (pathname === '/assets/aradhya-pay-icon.png' && req.method === 'GET' && brandIconBuf) {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' });
      return res.end(brandIconBuf);
    }

    if (pathname === '/' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, must-revalidate'
      });
      return res.end(landingHtml);
    }

    if (await handleMerchantPortal(req, res, pathname)) {
      return;
    }

    // In-process supervisor status for Admin Hub (/api/services & /api/logs/stream)
    if (pathname === '/api/services' && req.method === 'GET') {
      const upSec = Math.floor(process.uptime());
      const origin = process.env.YOUPI_SINGLE_ORIGIN_URL;
      const services = [
        { id: 'payment-api', name: 'Payment Core REST API', port: PUBLIC_PORT, publicUrl: `${origin}/health`, pid: process.pid, status: 'RUNNING', uptimeSeconds: upSec },
        { id: 'checkout-portal', name: `${BRAND_NAME} Checkout Portal`, port: PUBLIC_PORT, publicUrl: `${origin}/`, pid: process.pid, status: 'RUNNING', uptimeSeconds: upSec },
        { id: 'merchant-admin', name: `${BRAND_NAME} Merchant Admin`, port: PUBLIC_PORT, publicUrl: `${origin}/admin`, pid: process.pid, status: 'RUNNING', uptimeSeconds: upSec }
      ];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(services));
    }

    if (pathname.startsWith('/api/services/') && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ success: true, message: `Services run in-process on ${BRAND_NAME} Gateway` }));
    }

    if (pathname === '/api/logs/stream' && req.method === 'GET') {
      if (!isAdminRequest(req)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized' }));
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive'
      });
      const ts = new Date().toISOString();
      res.write(`data: ${JSON.stringify({ service: 'gateway', level: 'info', timestamp: ts, message: `${BRAND_NAME} Production Gateway running in-process (PID ${process.pid})` })}\n\n`);
      const timer = setInterval(() => {
        if (!res.writableEnded) res.write(': keepalive\n\n');
      }, 15000);
      req.on('close', () => clearInterval(timer));
      return;
    }

    if (pathname === '/api/v1/admin/observers' && req.method === 'GET') {
      if (!isAdminRequest(req)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'Unauthorized' }));
      }
      if (gmailPoller.lifecycleState !== 'ACTIVE' || !gmailPoller.isRunning) {
        try { await gmailPoller.startBootLifecycle(); } catch {}
      }
      const reqUrlObj = new URL(req.url, process.env.YOUPI_SINGLE_ORIGIN_URL);
      const qMerchantId = (reqUrlObj.searchParams.get('merchantId') || '').trim();
      const devices = qMerchantId
        ? rawDb.prepare('SELECT * FROM android_devices WHERE merchant_id = ? ORDER BY created_at DESC').all(qMerchantId)
        : rawDb.prepare('SELECT * FROM android_devices ORDER BY created_at DESC').all();
      const now = Date.now();
      const androidHealth = devices.map(d => {
        const lastSeen = d.last_heartbeat_at ? new Date(d.last_heartbeat_at).getTime() : 0;
        const isConnected = (now - lastSeen) < 180000;
        return {
          id: d.id,
          name: d.device_name,
          model: d.device_model,
          status: isConnected ? 'CONNECTED' : 'DISCONNECTED',
          lastSeenAt: d.last_heartbeat_at,
          lastObservationAt: d.last_observation_at
        };
      });
      const obsCount = rawDb.prepare('SELECT count(*) as cnt FROM payment_observations').get()?.cnt || 0;
      const gmailActive = gmailPoller.lifecycleState === 'ACTIVE' || gmailPoller.isRunning;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        gmail: {
          status: gmailPoller.lifecycleState || (gmailActive ? 'ACTIVE' : 'STANDBY'),
          isLoggedIn: Boolean(gmailPoller.credentials?.refreshToken),
          isRunning: Boolean(gmailPoller.isRunning),
          emailsObserved: gmailPoller.processedMessageIds?.size || 0,
          observationsInDb: obsCount,
          lastCheckedAt: gmailPoller.lastPollAt ? gmailPoller.lastPollAt.toISOString() : null,
          degradedReason: gmailPoller.degradedReason || null
        },
        android: { devices: androidHealth, totalDevices: devices.length },
        sms: { status: 'STANDBY', isPaired: false, isRunning: false, messagesObserved: 0, lastSeenAt: null }
      }));
    }

    if (pathname === '/oauth/callback') {
      const urlObj = new URL(req.url, process.env.YOUPI_SINGLE_ORIGIN_URL);
      if ((urlObj.searchParams.get('state') || '').startsWith('m_')) {
        if (await handleMerchantPortal(req, res, pathname)) return;
      }
      return gmailRawServer.emit('request', req, res);
    }

    if (pathname.startsWith('/oauth/')) {
      return gmailRawServer.emit('request', req, res);
    }

    if (
      pathname === '/youpi-sms-gateway.apk' ||
      pathname === '/downloads/youpi-sms-gateway.apk' ||
      pathname === '/aradhya-pay-sms-gateway.apk' ||
      pathname === '/downloads/aradhya-pay-sms-gateway.apk'
    ) {
      req.url = '/youpi-sms-gateway.apk';
      return paymentRawServer.emit('request', req, res);
    }

    if (pathname === '/aradhya-pay.js') {
      req.url = '/youpi.js';
      return checkoutRawServer.emit('request', req, res);
    }

    if (
      pathname === '/health' ||
      pathname.startsWith('/api/v1/') ||
      pathname.startsWith('/v1/') ||
      pathname.startsWith('/webhooks/') ||
      pathname === '/youpi.js'
    ) {
      return paymentRawServer.emit('request', req, res);
    }

    if (pathname.startsWith('/fonts/')) {
      return adminRawServer.emit('request', req, res);
    }

    if (
      pathname === '/admin' ||
      pathname.startsWith('/admin/') ||
      pathname.startsWith('/api/')
    ) {
      if (pathname.startsWith('/admin/')) {
        req.url = rawUrl.replace(/^\/admin/, '') || '/';
      }
      return adminRawServer.emit('request', req, res);
    }

    return checkoutRawServer.emit('request', req, res);
  } catch (err) {
    console.error('[GatewayError]', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
    }
    if (!res.writableEnded) {
      res.end(JSON.stringify({ error: err?.message || 'Internal Server Error' }));
    }
  }
});

gateway.listen(PUBLIC_PORT, '0.0.0.0', () => {
  console.log(`🟢 ${BRAND_NAME} Production Gateway listening on port ${PUBLIC_PORT} (DB: ${process.env.SQLITE_DB_PATH})`);
});

process.on('uncaughtException', (err) => {
  console.error('[UncaughtException]', err);
});
process.on('unhandledRejection', (reason) => {
  console.error('[UnhandledRejection]', reason);
});

const shutdown = () => {
  gateway.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
