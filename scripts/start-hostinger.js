import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getDatabase, ensureDatabaseInitialized, runMigrations } from '../packages/db/src/index.js';
import { createPaymentApp } from '../apps/payment-api/src/index.js';
import { CheckoutServer } from '../apps/checkout-portal/src/server.js';
import { AdminServer } from '../apps/merchant-admin/src/server.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

try {
  const rootEnv = path.resolve(rootDir, '.env');
  if (fs.existsSync(rootEnv) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(rootEnv);
  }
} catch {}

const dataDir = path.join(rootDir, 'data');
fs.mkdirSync(dataDir, { recursive: true });

process.env.DEFAULT_APP_NAME = (process.env.DEFAULT_APP_NAME || '').trim() || 'Aradhya Pay';
process.env.YOUPI_MODE = 'localhost';
process.env.YOUPI_ALLOW_LOCALHOST_MODE = 'true';
process.env.USE_SQLITE_FALLBACK = process.env.USE_SQLITE_FALLBACK || 'true';
process.env.SQLITE_DB_PATH = process.env.SQLITE_DB_PATH || path.join(dataDir, 'youpi_pg.sqlite');

const BRAND_NAME = process.env.DEFAULT_APP_NAME;
const PUBLIC_PORT = Number(process.env.PORT || 3000);

// Initialize shared SQLite DB and in-process HTTP apps (zero extra .listen() calls)
const db = getDatabase();
ensureDatabaseInitialized(db);
runMigrations(db);

// Ensure default merchant branding uses Aradhya Pay if still set to default
try {
  const row = db.prepare('SELECT id, branding FROM merchants LIMIT 1').get();
  if (row) {
    let branding = {};
    try { branding = row.branding ? JSON.parse(row.branding) : {}; } catch {}
    if (!branding.appName || /youpi/i.test(branding.appName)) {
      branding.appName = BRAND_NAME;
      db.prepare('UPDATE merchants SET branding = ? WHERE id = ?').run(JSON.stringify(branding), row.id);
    }
  }
} catch {}

const paymentApp = createPaymentApp(db);
const paymentRawServer = paymentApp.rawServer;
const checkoutRawServer = new CheckoutServer().createServer();
const adminRawServer = new AdminServer({ db }).createServer();

const landingHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${BRAND_NAME} — Self-Hosted UPI Payment Gateway</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #f8fafc; margin: 0; display: grid; place-items: center; min-height: 100vh; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 16px; padding: 36px 40px; max-width: 460px; text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
    h1 { margin: 0 0 10px; font-size: 1.8rem; color: #38bdf8; }
    p { margin: 0 0 24px; color: #94a3b8; line-height: 1.5; }
    .btn { display: inline-block; background: #0284c7; color: #fff; text-decoration: none; padding: 12px 24px; border-radius: 10px; font-weight: 600; }
    .btn:hover { background: #0369a1; }
    .badge { display: inline-block; font-size: 0.75rem; background: #064e3b; color: #34d399; padding: 4px 10px; border-radius: 999px; margin-bottom: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">● Gateway Online</div>
    <h1>${BRAND_NAME}</h1>
    <p>Self-Hosted UPI Payment Gateway &amp; Merchant Hub for <strong>upi.aradhyaerp.in</strong>.</p>
    <a class="btn" href="/admin">Open Merchant Admin Hub</a>
  </div>
</body>
</html>`;

// IMPORTANT: LiteSpeed lsnode.js intercepts the single .listen() call in the process.
const gateway = http.createServer((req, res) => {
  const rawUrl = req.url || '/';
  const pathname = rawUrl.split('?')[0];

  if (pathname === '/' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(landingHtml);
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
});

gateway.listen(PUBLIC_PORT, '0.0.0.0', () => {
  console.log(`🟢 ${BRAND_NAME} Gateway listening on port ${PUBLIC_PORT} (in-process mode)`);
});

const shutdown = () => {
  gateway.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
