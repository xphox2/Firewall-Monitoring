import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

// Minimal production-shell server for Playwright: the V2 SPA is served under
// /admin/v2 and the sign-in page at /admin/login exactly like the Go binary
// does, and the built assets come from cmd/api/static. API calls are
// intercepted by page.route() in the tests.
const here = resolve(fileURLToPath(new URL('.', import.meta.url)));
const repo = resolve(here, '..', '..');
const staticRoot = join(repo, 'cmd', 'api', 'static');
const shellPath = join(repo, 'web', 'admin', 'admin-v2.html');
const port = Number(process.env.E2E_PORT || 4173);

const TYPES = {
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
};

/*
 * The shell is sent the way the Go binary sends it: the template's
 * `{{ .Nonce }}` stamped with a fresh nonce, under the server's
 * Content-Security-Policy (SecureHeaders in internal/api/middleware). So an
 * inline script without the nonce, an eval or an off-origin fetch fails
 * here as it would in production, instead of only after a deploy.
 */
function cspFor(nonce) {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline'",
    "connect-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

async function sendShell(res, { preauthCookie = false } = {}) {
  const nonce = randomBytes(16).toString('base64');
  const body = (await readFile(shellPath, 'utf8')).replaceAll('{{ .Nonce }}', nonce);
  const headers = {
    'Content-Type': TYPES['.html'],
    'Cache-Control': 'no-store',
    'Content-Security-Policy': cspFor(nonce),
  };
  // GET /admin/login issues the pre-auth CSRF cookie (SetPreauthCSRFCookie):
  // readable by script, echoed back as X-CSRF-Token on the login POSTs.
  if (preauthCookie) {
    headers['Set-Cookie'] = `preauth_csrf=${randomBytes(32).toString('hex')}; Path=/; SameSite=Lax`;
  }
  res.writeHead(200, headers);
  res.end(body);
}

async function sendFile(res, path, type) {
  const body = await readFile(path);
  res.writeHead(200, {
    'Content-Type': type || TYPES[extname(path)] || 'application/octet-stream',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');
  const pathname = decodeURIComponent(url.pathname);
  try {
    if (pathname === '/admin/v2' || pathname.startsWith('/admin/v2/')) {
      await sendShell(res);
      return;
    }
    if (pathname === '/admin/login') {
      await sendShell(res, { preauthCookie: true });
      return;
    }
    if (pathname.startsWith('/static/')) {
      const file = normalize(join(staticRoot, pathname.slice('/static/'.length)));
      if (!file.startsWith(staticRoot + sep)) {
        res.writeHead(403).end('forbidden');
        return;
      }
      await sendFile(res, file);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }
});

server.listen(port, '127.0.0.1', () => {
  console.log(`V2 e2e shell on http://127.0.0.1:${port}/admin/v2`);
});
