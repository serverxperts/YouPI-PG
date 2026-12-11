import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

try {
  const rootEnv = path.resolve(rootDir, '.env');
  if (fs.existsSync(rootEnv) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(rootEnv);
  }
} catch {}

const PAYMENT_API_PORT = Number(process.env.PAYMENT_API_PORT || 6100);
const CHECKOUT_PORTAL_PORT = Number(process.env.CHECKOUT_PORTAL_PORT || 7000);
const MERCHANT_ADMIN_PORT = Number(process.env.MERCHANT_ADMIN_PORT || 6001);
const CONTROL_CENTER_PORT = Number(process.env.CONTROL_CENTER_PORT || 8090);
const PUBLIC_PORT = Number(process.env.PORT || 3000);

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
      res.writeHead(503, { 'Content-Type': 'application/json', 'Retry-After': '3' });
    }
    res.end(JSON.stringify({ status: 'STARTING', error: 'Upstream service starting', detail: err.message }));
  });
  req.pipe(proxyReq, { end: true });
}

// IMPORTANT: LiteSpeed lsnode.js globally intercepts the FIRST http.Server.listen() call
// in this process. So ONLY this gateway server may call .listen() in the main process;
// all internal YouPI-PG services run in a clean child `node scripts/start.js` process.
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

gateway.listen(PUBLIC_PORT, '0.0.0.0', () => {
  console.log(`🟢 Hostinger Gateway listening on port ${PUBLIC_PORT}`);
});

// Spawn clean Node child process for YouPI-PG services (unaffected by lsnode.js)
const dataDir = path.join(rootDir, 'data');
fs.mkdirSync(dataDir, { recursive: true });

const childEnv = {
  ...process.env,
  YOUPI_MODE: 'localhost',
  YOUPI_ALLOW_LOCALHOST_MODE: 'true',
  YOUPI_BIND_HOST: '127.0.0.1',
  USE_SQLITE_FALLBACK: process.env.USE_SQLITE_FALLBACK || 'true',
  SQLITE_DB_PATH: process.env.SQLITE_DB_PATH || path.join(dataDir, 'youpi_pg.sqlite'),
};
delete childEnv.PORT;

console.log('🚀 Spawning clean YouPI-PG supervisor child process...');
const supervisor = spawn(process.execPath, [path.join(__dirname, 'start.js')], {
  cwd: rootDir,
  env: childEnv,
  stdio: 'inherit',
});

supervisor.on('exit', (code, signal) => {
  console.error(`⚠️ YouPI-PG supervisor exited (code=${code}, signal=${signal})`);
});

const shutdown = () => {
  gateway.close();
  if (supervisor && !supervisor.killed) {
    supervisor.kill('SIGTERM');
  }
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
