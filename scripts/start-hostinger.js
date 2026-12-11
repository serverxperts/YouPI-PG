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

process.env.YOUPI_MODE = 'localhost';
process.env.YOUPI_ALLOW_LOCALHOST_MODE = 'true';
process.env.USE_SQLITE_FALLBACK = process.env.USE_SQLITE_FALLBACK || 'true';
process.env.SQLITE_DB_PATH = process.env.SQLITE_DB_PATH || path.join(dataDir, 'youpi_pg.sqlite');

const PUBLIC_PORT = Number(process.env.PORT || 3000);

// Initialize shared SQLite DB and in-process HTTP apps (zero extra .listen() calls)
const db = getDatabase();
ensureDatabaseInitialized(db);
runMigrations(db);

const paymentApp = createPaymentApp(db);
const paymentRawServer = paymentApp.rawServer;
const checkoutRawServer = new CheckoutServer().createServer();
const adminRawServer = new AdminServer({ db }).createServer();

// IMPORTANT: LiteSpeed lsnode.js intercepts the single .listen() call in the process.
// Dispatching in-process to rawServer.emit('request', req, res) avoids child processes
// and EADDRINUSE / ECONNREFUSED across LiteSpeed workers.
const gateway = http.createServer((req, res) => {
  const rawUrl = req.url || '/';
  const pathname = rawUrl.split('?')[0];

  if (
    pathname === '/health' ||
    pathname.startsWith('/api/') ||
    pathname.startsWith('/v1/') ||
    pathname.startsWith('/webhooks/') ||
    pathname === '/youpi.js'
  ) {
    return paymentRawServer.emit('request', req, res);
  }

  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    req.url = rawUrl.replace(/^\/admin/, '') || '/';
    return adminRawServer.emit('request', req, res);
  }

  return checkoutRawServer.emit('request', req, res);
});

gateway.listen(PUBLIC_PORT, '0.0.0.0', () => {
  console.log(`🟢 YOUPI PG Hostinger Gateway listening on port ${PUBLIC_PORT} (in-process mode)`);
});

const shutdown = () => {
  gateway.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
