import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runMigrations } from '../packages/db/src/migrate.js';
import { startControlCenter } from '../apps/control-center/src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

try {
  const rootEnv = path.resolve(rootDir, '.env');
  if (fs.existsSync(rootEnv) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(rootEnv);
  }
} catch {}

// Internal services run on loopback; Hostinger lsnode.js binds to the FIRST .listen() call.
process.env.YOUPI_MODE = 'localhost';
process.env.YOUPI_ALLOW_LOCALHOST_MODE = 'true';
process.env.YOUPI_BIND_HOST = '127.0.0.1';
process.env.USE_SQLITE_FALLBACK = process.env.USE_SQLITE_FALLBACK || 'true';
process.env.SQLITE_DB_PATH = process.env.SQLITE_DB_PATH || path.join(rootDir, 'data', 'youpi_pg.sqlite');

const PAYMENT_API_PORT = Number(process.env.PAYMENT_API_PORT || 6100);
const CHECKOUT_PORTAL_PORT = Number(process.env.CHECKOUT_PORTAL_PORT || 7000);
const MERCHANT_ADMIN_PORT = Number(process.env.MERCHANT_ADMIN_PORT || 6001);
const CONTROL_CENTER_PORT = Number(process.env.CONTROL_CENTER_PORT || 8090);
const PUBLIC_PORT = Number(process.env.PORT || 3000);

let servicesReady = false;
let startupError = null;
let cc = null;

function proxyRequest(req, res, targetPort, targetPath) {
  const headers = { ...req.headers, host: `127.0.0.1:${targetPort}` };
  const proxyReq = http.request(
    {
      hostname: '127.0.0.1',
      port: targetPort,
      path: targetPath,
      method: req.method,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res, { end: true });
    }
  );
  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
    }
    res.end(JSON.stringify({ error: 'Upstream service unavailable', detail: err.message }));
  });
  req.pipe(proxyReq, { end: true });
}

const gateway = http.createServer((req, res) => {
  const rawUrl = req.url || '/';
  const pathname = rawUrl.split('?')[0];

  if (!servicesReady) {
    if (pathname === '/health') {
      res.writeHead(startupError ? 500 : 200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({
        status: startupError ? 'ERROR' : 'STARTING',
        service: 'youpi-pg-hostinger',
        ...(startupError ? { error: startupError } : {})
      }));
    }
    res.writeHead(503, { 'Content-Type': 'text/plain', 'Retry-After': '5' });
    return res.end(startupError
      ? `YouPI-PG startup error: ${startupError}`
      : 'YouPI-PG services are starting up, please refresh in a few seconds...');
  }

  if (
    pathname === '/health' ||
    pathname.startsWith('/api/') ||
    pathname.startsWith('/v1/') ||
    pathname.startsWith('/webhooks/') ||
    pathname === '/youpi.js'
  ) {
    return proxyRequest(req, res, PAYMENT_API_PORT, rawUrl);
  }

  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    const stripped = rawUrl.replace(/^\/admin/, '') || '/';
    return proxyRequest(req, res, MERCHANT_ADMIN_PORT, stripped);
  }

  if (pathname === '/control' || pathname.startsWith('/control/')) {
    const stripped = rawUrl.replace(/^\/control/, '') || '/';
    return proxyRequest(req, res, CONTROL_CENTER_PORT, stripped);
  }

  return proxyRequest(req, res, CHECKOUT_PORTAL_PORT, rawUrl);
});

// Listen FIRST so LiteSpeed lsnode.js attaches to this gateway server!
gateway.listen(PUBLIC_PORT, '0.0.0.0', () => {
  console.log(`🟢 Hostinger Gateway listening on port ${PUBLIC_PORT}`);
});

// Boot internal services immediately (independent of listen callback in case lsnode.js wraps it)
(async () => {
  try {
    console.log('🚀 Starting YOUPI PG V2 internal services...');
    fs.mkdirSync(path.dirname(process.env.SQLITE_DB_PATH), { recursive: true });
    runMigrations();
    cc = await startControlCenter();
    await cc.processManager.startAll();
    servicesReady = true;
    console.log(`[✓] Internal services ready (API:${PAYMENT_API_PORT}, Checkout:${CHECKOUT_PORTAL_PORT}, Admin:${MERCHANT_ADMIN_PORT})`);
  } catch (err) {
    startupError = err?.message || String(err);
    console.error('❌ Failed to start internal services:', err);
  }
})();

const shutdown = async () => {
  gateway.close();
  if (cc) await cc.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
