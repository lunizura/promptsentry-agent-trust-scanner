// Local static server for the PromptSentry site.
// Unlike `python3 -m http.server`, it sends
// `Access-Control-Allow-Origin: *` on the published agent files so other
// agent sites — and the conformance file check — can read them
// cross-origin, as the Open Agentic Web spec requires. Production hosting
// must do the same over HTTPS (see _headers / vercel.json / README
// "Hosting and CORS").
//
// Hardening (mirrored in _headers / vercel.json where the platform allows):
// loopback Host allowlist (DNS-rebinding guard), GET/HEAD only, dotfiles /
// tests/ / package.json / serve.mjs denied, realpath containment so a
// symlink cannot escape the site root, and CSP / nosniff / referrer /
// permissions headers on every response, errors included.
//
//   node serve.mjs [--port 8080]
import { createServer } from 'node:http';
import { readFile, realpath, stat } from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.md': 'text/markdown; charset=utf-8',
};
// Files other agent sites must be able to fetch cross-origin.
const CORS_FILES = /(^|\/)(agent-manifest\.json|agent-network\.json|[^/]+\.network\.json|site-actions-module\.js|site-actions\.js|scanner\.js)$/;
// Never served, even though they live in the site folder.
const DENIED_FILES = new Set(['package.json', 'serve.mjs']);

const SECURITY_HEADERS = {
  // Mirrors the <meta> CSP in index.html, plus frame-ancestors (which a
  // meta tag cannot express). connect-src https: is for the BYOK router.
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; " +
    "img-src 'self' data:; connect-src 'self' https: http://127.0.0.1:* " +
    "http://localhost:*; object-src 'none'; base-uri 'self'; " +
    "form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy':
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), ' +
    'interest-cohort=()',
};

function isDeniedPath(pathname) {
  const segments = pathname.split(/[\\/]+/).filter(Boolean);
  return segments.some((seg) => {
    const lower = seg.toLowerCase();
    return lower.startsWith('.') || lower === 'tests' || DENIED_FILES.has(lower);
  });
}

function hostAllowed(hostHeader, extraAllowed) {
  if (!hostHeader || typeof hostHeader !== 'string') return false;
  let host = hostHeader.trim().toLowerCase();
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end === -1) return false;
    host = host.slice(1, end); // [::1]:8080 -> ::1
  } else {
    host = host.split(':')[0];
  }
  host = host.replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') ||
      host === '127.0.0.1' || host === '::1') return true;
  return extraAllowed.has(host);
}

export function createSiteServer(root = ROOT, options = {}) {
  const extraAllowed = new Set(
    (options.allowedHosts || []).map((h) => String(h).toLowerCase()));
  let rootReal;
  try { rootReal = realpathSync(root); } catch { rootReal = path.resolve(root); }

  return createServer(async (req, res) => {
    const send = (status, headers, body) => {
      res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    const fail = (status, text, headers = {}) =>
      send(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers }, text);

    try {
      if (!hostAllowed(req.headers.host, extraAllowed)) {
        fail(403, 'Forbidden host');
        return;
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        fail(405, 'Method not allowed', { Allow: 'GET, HEAD' });
        return;
      }
      const url = new URL(req.url || '/', 'http://localhost');
      let pathname;
      try {
        pathname = decodeURIComponent(url.pathname);
      } catch {
        fail(400, 'Bad request');
        return;
      }
      if (pathname.includes('\0')) { fail(400, 'Bad request'); return; }
      // Network URL convention <site-base>/promptsentry: serve the page so
      // humans opening it directly land somewhere useful (same rewrite as
      // vercel.json; Netlify/Cloudflare need a _redirects file for this).
      if (pathname === '/promptsentry' || pathname === '/promptsentry/') {
        pathname = '/index.html';
      }
      if (pathname.endsWith('/')) pathname += 'index.html';
      if (isDeniedPath(pathname)) { fail(403, 'Forbidden'); return; }

      const candidate = path.normalize(path.join(rootReal, '.' + pathname));
      if (candidate !== rootReal &&
          !candidate.startsWith(rootReal + path.sep)) {
        fail(403, 'Forbidden');
        return;
      }
      // Resolve symlinks and re-check containment + the deny list on the
      // real target, so an in-root symlink cannot escape or alias a
      // denied file (tests/, package.json, dotfiles, ...).
      let file;
      try {
        file = await realpath(candidate);
      } catch {
        fail(404, 'Not found');
        return;
      }
      if (file !== rootReal && !file.startsWith(rootReal + path.sep)) {
        fail(403, 'Forbidden');
        return;
      }
      if (isDeniedPath(path.relative(rootReal, file))) {
        fail(403, 'Forbidden');
        return;
      }
      const info = await stat(file).catch(() => null);
      if (!info || !info.isFile()) { fail(404, 'Not found'); return; }

      const body = await readFile(file);
      const headers = {
        'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream',
        'Content-Length': body.length,
        'Cache-Control': 'no-cache',
      };
      if (CORS_FILES.test(pathname)) {
        headers['Access-Control-Allow-Origin'] = '*';
      }
      send(200, headers, body);
    } catch {
      if (!res.headersSent) fail(404, 'Not found');
      else res.end();
    }
  });
}

const isMainModule = process.argv[1] && (() => {
  const argPath = path.resolve(process.argv[1]);
  const selfPath = path.resolve(fileURLToPath(import.meta.url));
  return process.platform === 'win32'
    ? argPath.toLowerCase() === selfPath.toLowerCase()
    : argPath === selfPath;
})();
if (isMainModule) {
  const portArg = process.argv.indexOf('--port');
  const port = portArg !== -1 ? Number(process.argv[portArg + 1]) : 8080;
  createSiteServer().listen(port, '127.0.0.1', () => {
    console.log(`PromptSentry site at http://127.0.0.1:${port}/`);
    console.log('Agent files send Access-Control-Allow-Origin: *');
  });
}
