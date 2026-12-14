'use strict';
// HTTP side of the C02 engine: fetches /~/... URLs from the real site, translates headers
// and cookies, and rewrites HTML, CSS and JavaScript on the way back.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const C = require('../client/rewrite.js');
const { request, decoded, readAll, BlockedError } = require('./net');
const { sameSite } = require('./cookies');

// Changes whenever the rewriter or runtime changes, so cached rewritten files are refetched.
const BUILD = (() => {
  const h = crypto.createHash('sha1');
  for (const f of ['rewrite.js', 'client.js']) {
    try {
      h.update(fs.readFileSync(path.join(__dirname, '..', 'client', f)));
    } catch {}
  }
  return h.digest('hex').slice(0, 10);
})();

const DROP_REQUEST = new Set([
  'host', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'accept-encoding', 'cookie', 'origin', 'referer', 'priority',
]);

const DROP_RESPONSE = new Set([
  'set-cookie', 'content-security-policy', 'content-security-policy-report-only', 'x-frame-options',
  'strict-transport-security', 'cross-origin-opener-policy', 'cross-origin-embedder-policy',
  'cross-origin-resource-policy', 'clear-site-data', 'alt-svc', 'report-to', 'reporting-endpoints', 'nel',
  'origin-agent-cluster', 'document-policy', 'permissions-policy', 'referrer-policy', 'service-worker-allowed',
  'link', 'connection', 'keep-alive', 'transfer-encoding', 'expect-ct', 'public-key-pins', 'accept-ch',
  'critical-ch', 'x-xss-protection', 'supports-loading-mode', 'speculation-rules', 'no-vary-search',
]);

const NAVIGATION_DESTS = new Set(['document', 'iframe', 'frame', 'embed', 'object']);
let DEBUG = process.env.C02_DEBUG === '1';
const setDebug = (value) => {
  DEBUG = Boolean(value);
};

// Body for a uBO "redirect" resource (e.g. a no-op script instead of an ad library).
function redirectBody(redirect) {
  const type = String(redirect.contentType || 'text/plain');
  if (type.includes(';base64')) return { type: type.replace(';base64', ''), body: Buffer.from(redirect.body || '', 'base64') };
  return { type, body: Buffer.from(redirect.body || '', 'utf8') };
}

// ETags are wrapped so the browser's own cache can revalidate rewritten files safely.
// The prefix also carries the privacy settings' revision: pages cached under old settings
// (which are baked into the injected runtime config) are refetched.
const etagPrefix = (salt) => `W/"c02${BUILD}${salt}-`;
const wrapEtag = (tag, salt) => `${etagPrefix(salt)}${Buffer.from(tag).toString('base64url')}"`;
const unwrapEtags = (value, salt) =>
  value
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t.startsWith(etagPrefix(salt)))
    .map((t) => {
      try {
        return Buffer.from(t.slice(etagPrefix(salt).length, -1), 'base64url').toString();
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .join(', ');

function ourOrigin(req) {
  // The engine sets c02Origin per request (it knows about HTTPS and trusted reverse proxies).
  return req.c02Origin || `http://${req.headers.host || 'localhost'}`;
}

// The proxied page that made this request (from the Referer), or null.
function referrerTarget(req) {
  const ref = req.headers.referer;
  if (!ref) return null;
  try {
    const u = new URL(ref);
    if (u.origin !== ourOrigin(req)) return null;
    const d = C.decodePath(u.pathname + u.search);
    return d ? new URL(d.url) : null;
  } catch {
    return null;
  }
}

function fromShell(req) {
  try {
    return new URL(req.headers.referer).origin === ourOrigin(req) && !referrerTarget(req);
  } catch {
    return false;
  }
}

// strict-origin-when-cross-origin, the browser default.
function refererFor(ref, target) {
  if (ref.protocol === 'https:' && target.protocol === 'http:') return null;
  if (ref.origin === target.origin) return ref.href.replace(/#.*$/, '');
  return ref.origin + '/';
}

function rewriteKind(dest, ctype, kind, mode) {
  const html = /\btext\/html\b|application\/xhtml\+xml/.test(ctype);
  if (kind === 'w' || kind === 'mw') return /json|html/.test(ctype) ? null : 'worker';
  if (NAVIGATION_DESTS.has(dest)) return html || !ctype ? 'html' : null;
  if (dest === 'script') return /json|html|image\/|video\/|audio\//.test(ctype) ? null : 'js';
  if (dest === 'worker' || dest === 'sharedworker') return 'worker';
  if (dest === 'style') return /html/.test(ctype) ? null : 'css';
  if (!dest && mode === 'navigate' && html) return 'html';
  return null;
}

function charsetOf(ctype, buf, sniffHtml) {
  if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return 'utf-8';
  if (buf[0] === 0xff && buf[1] === 0xfe) return 'utf-16le';
  if (buf[0] === 0xfe && buf[1] === 0xff) return 'utf-16be';
  const m = /charset=["']?([\w-]+)/i.exec(ctype);
  if (m) return m[1];
  if (sniffHtml) {
    const head = buf.subarray(0, 2048).toString('latin1');
    const meta = /<meta[^>]+charset\s*=\s*["']?([\w-]+)/i.exec(head);
    if (meta) return meta[1];
  }
  return 'utf-8';
}

function decodeText(buf, ctype, sniffHtml) {
  const label = charsetOf(ctype, buf, sniffHtml);
  try {
    return new TextDecoder(label).decode(buf);
  } catch {
    return new TextDecoder('utf-8').decode(buf);
  }
}

function injection(cfg, extra = '') {
  const json = JSON.stringify(cfg).replace(/</g, '\\u003c');
  return (
    `<script data-c02>self.__c02cfg=${json};</script>` +
    `<script data-c02 src="/c02/rewrite.js?v=${BUILD}"></script>` +
    `<script data-c02 src="/c02/client.js?v=${BUILD}"></script>` +
    extra
  );
}

// Shield's element hiding CSS and uBO scriptlets for a page, as markup. Scriptlets run right
// after the C02 runtime and before any of the page's own scripts.
// Rewritten scriptlets are the same for every page on a host, so they're cached.
const markupCache = new Map();
function shieldMarkup(shield, pageUrl) {
  if (!shield) return '';
  let host;
  try {
    host = new URL(pageUrl).hostname;
  } catch {
    return '';
  }
  const key = `${shield.revision}|${host}`;
  if (markupCache.has(key)) return markupCache.get(key);
  let cosmetic;
  try {
    cosmetic = shield.cosmetics(pageUrl);
  } catch {
    return '';
  }
  let out = '';
  if (cosmetic.styles) out += `<style data-c02-shield>${cosmetic.styles.replace(/<\/style/gi, '<\\/style')}</style>`;
  // Each scriptlet bundle declares the same helpers (e.g. `class JSONPath`), so each gets its
  // own function scope instead of sharing the page's global scope.
  for (const code of cosmetic.scripts) {
    out += `<script data-c02-shield>(function(){${C.rewriteJS(code).replace(/<\/script/gi, '<\\/script')}\n})();</script>`;
  }
  if (markupCache.size > 300) markupCache.delete(markupCache.keys().next().value);
  markupCache.set(key, out);
  return out;
}

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function sendError(res, status, message, dest, target) {
  if (res.headersSent) return res.destroy();
  if (NAVIGATION_DESTS.has(dest)) {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(`<!doctype html><meta charset="utf-8"><title>Can't load page</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b10;color:#e8e8ec;font:15px/1.6 system-ui,sans-serif}
main{max-width:520px;padding:24px}h1{font-size:20px;margin:0 0 8px}p{color:#9a9aa6;margin:0 0 6px}code{color:#c8b8ff}</style>
<main><h1>Can't load this page</h1><p>${escapeHtml(message)}</p>${target ? `<p><code>${escapeHtml(target)}</code></p>` : ''}</main>`);
    return;
  }
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
  res.end(message);
}

function errorMessage(err, target) {
  if (err instanceof BlockedError) return err.message;
  const code = err.code || (err.cause && err.cause.code);
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'ENOENT' || code === 'EAI_NONAME' || code === 'EAI_NODATA') {
    return `This computer couldn't look up ${target.hostname}. The site may not exist, or this computer's network or DNS blocks it.`;
  }
  if (code === 'ECONNREFUSED') return `${target.host} refused the connection.`;
  if (code === 'ECONNRESET') return `The connection to ${target.host} was reset. This network may block the site.`;
  if (/certificate|CERT|SSL|TLS/i.test(String(code) + err.message)) return `Secure connection to ${target.host} failed (${code || err.message}).`;
  return `Couldn't reach ${target.host}: ${err.message}`;
}

// Request headers that identify this device beyond a common Chrome profile.
const FINGERPRINT_HEADERS = [
  'sec-ch-ua-full-version', 'sec-ch-ua-full-version-list', 'sec-ch-ua-arch', 'sec-ch-ua-bitness', 'sec-ch-ua-model',
  'sec-ch-ua-platform-version', 'sec-ch-ua-wow64', 'sec-ch-ua-form-factors', 'sec-ch-device-memory', 'device-memory',
  'sec-ch-dpr', 'dpr', 'sec-ch-viewport-width', 'sec-ch-viewport-height', 'viewport-width', 'sec-ch-width', 'width',
  'rtt', 'downlink', 'ect', 'save-data',
];

const DEFAULT_PRIVACY = { fingerprint: true, cache: false, cookies: false, seed: 0, revision: 0 };

async function handleProxy(req, res, jar, shield, privacy = DEFAULT_PRIVACY) {
  const salt = privacy.cache ? `r${privacy.revision}` : '';
  const origin = ourOrigin(req);
  const route = C.decodePath(req.url);
  let target;
  try {
    target = new URL(route.url);
  } catch {
    return sendError(res, 400, 'That address is not valid.', 'document');
  }
  const kind = route.kind;
  const dest = req.headers['x-c02-dest'] || req.headers['sec-fetch-dest'] || '';
  const mode = req.headers['sec-fetch-mode'] || '';
  const navigation = mode === 'navigate' || NAVIGATION_DESTS.has(dest);

  // ---- request headers
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (DROP_REQUEST.has(k) || k.startsWith('sec-fetch-') || k.startsWith('x-c02-') || k.startsWith('proxy-')) continue;
    headers[k] = v;
  }
  headers['accept-encoding'] = 'gzip, deflate, br' + (require('node:zlib').createZstdDecompress ? ', zstd' : '');
  if (!privacy.cache) {
    // Nothing from sites is cached, so never ask the site to revalidate either.
    delete headers['if-none-match'];
    delete headers['if-modified-since'];
  } else if (headers['if-none-match']) {
    const tags = unwrapEtags(headers['if-none-match'], salt);
    if (tags) headers['if-none-match'] = tags;
    else delete headers['if-none-match'];
  }
  if (privacy.fingerprint) {
    for (const h of FINGERPRINT_HEADERS) delete headers[h];
    // Matches navigator.languages in the runtime.
    headers['accept-language'] = 'en-US,en;q=0.9';
  }

  const ref = referrerTarget(req);
  const shell = !ref && fromShell(req);

  // ---- Shield (uBlock Origin lists)
  if (shield && shield.engine) {
    const verdict = shield.check(target.href, ref ? ref.href : null, dest || (navigation ? 'document' : ''));
    if (verdict && verdict.redirect) {
      const { type, body } = redirectBody(verdict.redirect);
      res.writeHead(200, { 'content-type': type, 'content-length': body.length, 'cache-control': 'no-store', 'x-c02-blocked': 'redirect' });
      return res.end(body);
    }
    if (verdict) {
      res.writeHead(403, { 'content-length': 0, 'cache-control': 'no-store', 'x-c02-blocked': '1' });
      return res.end();
    }
  }
  if (ref) {
    const r = refererFor(ref, target);
    if (r) headers.referer = r;
  } else if (shell && navigation) {
    headers.referer = 'https://www.google.com/';
  }
  if (req.headers.origin) headers.origin = ref ? ref.origin : 'null';

  let site = 'none';
  if (ref) site = ref.origin === target.origin ? 'same-origin' : sameSite(ref, target) ? 'same-site' : 'cross-site';
  else if (shell && navigation) site = 'cross-site';
  headers['sec-fetch-site'] = site;
  headers['sec-fetch-mode'] = mode || (navigation ? 'navigate' : 'no-cors');
  headers['sec-fetch-dest'] = dest || 'empty';
  if (navigation && req.headers['sec-fetch-user']) headers['sec-fetch-user'] = '?1';

  const cookie = jar.header(target, { site: ref, topLevel: navigation, method: req.method });
  if (cookie) headers.cookie = cookie;

  // ---- upstream
  const abort = new AbortController();
  res.on('close', () => {
    if (!res.writableFinished) abort.abort();
  });
  const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
  let up;
  try {
    up = await request(target, { method: req.method, headers, body: hasBody ? req : null, signal: abort.signal });
  } catch (err) {
    if (abort.signal.aborted) return;
    if (DEBUG) console.log(`[c02] FAIL ${req.method} ${dest || '-'} ${target.href.slice(0, 160)}: ${err.code || err.message}`);
    const blocked = err instanceof BlockedError;
    return sendError(res, blocked ? 403 : 502, errorMessage(err, target), dest || (navigation ? 'document' : ''), target.href);
  }

  // ---- response headers
  const status = up.statusCode;
  if (DEBUG && status >= 400) console.log(`[c02] ${status} ${req.method} ${dest || '-'} ${target.href.slice(0, 160)}`);
  if (up.headers['set-cookie']) jar.setFromHeaders(target, up.headers['set-cookie']);
  const out = {};
  for (const [k, v] of Object.entries(up.headers)) if (!DROP_RESPONSE.has(k)) out[k] = v;
  if (up.headers.location) {
    try {
      out.location = C.encode(new URL(up.headers.location, target), kind);
    } catch {
      delete out.location;
    }
  }
  if (up.headers.refresh) {
    out.refresh = String(up.headers.refresh).replace(/(;\s*url\s*=\s*)(.+)$/i, (m, pre, u) => pre + C.rewriteUrl(u.trim(), target.href));
  }
  if (!privacy.cache) {
    for (const h of ['etag', 'last-modified', 'expires', 'age', 'cache-control', 'pragma']) delete out[h];
    out['cache-control'] = 'no-store';
  } else if (up.headers.etag) {
    out.etag = wrapEtag(up.headers.etag, salt);
  }

  const ctype = String(up.headers['content-type'] || '').toLowerCase();
  const rewrite = status === 204 || status === 304 || req.method === 'HEAD' ? null : rewriteKind(dest, ctype, kind, mode);

  if (!rewrite) {
    res.writeHead(status, up.statusMessage, out);
    up.pipe(res);
    up.on('error', () => res.destroy());
    return;
  }

  let text;
  try {
    const buf = await readAll(decoded(up, up.headers['content-encoding']));
    text = decodeText(buf, ctype, rewrite === 'html');
  } catch (err) {
    return sendError(res, 502, `Couldn't read the response from ${target.host}: ${err.message}`, dest, target.href);
  }
  delete out['content-encoding'];
  delete out['content-length'];

  // Sites that refuse the proxy (bot protection) often send an empty error page.
  if (rewrite === 'html' && status >= 400 && !text.trim()) {
    return sendError(res, status, `${target.host} refused to serve this page through the proxy (HTTP ${status}). Some sites block proxies.`, dest || 'document', target.href);
  }

  C.origin = origin;
  let body;
  let type;
  if (rewrite === 'html') {
    const runtimePrivacy = clientPrivacy(privacy);
    const cookie = privacy.cookies ? jar.visible(target) : '';
    const srcdocInject = (base) => injection({ cookie, base, privacy: runtimePrivacy });
    body = C.rewriteHTML(text, target.href, { inject: injection({ cookie, privacy: runtimePrivacy }, shieldMarkup(shield, target.href)), srcdocInject });
    type = ctype.includes('xhtml') ? 'application/xhtml+xml' : 'text/html';
  } else if (rewrite === 'css') {
    body = C.rewriteCSS(text, target.href);
    type = 'text/css';
  } else if (rewrite === 'js') {
    body = C.rewriteJS(text);
    type = 'text/javascript';
  } else {
    const prelude =
      kind === 'mw'
        ? `import "${workerConfigUrl(privacy)}";import "/c02/rewrite.js?v=${BUILD}";import "/c02/client.js?v=${BUILD}";\n`
        : `importScripts("${workerConfigUrl(privacy)}","/c02/rewrite.js?v=${BUILD}","/c02/client.js?v=${BUILD}");\n`;
    body = prelude + C.rewriteJS(text);
    type = 'text/javascript';
  }
  const bytes = Buffer.from(body, 'utf8');
  out['content-type'] = `${type}; charset=utf-8`;
  out['content-length'] = bytes.length;
  res.writeHead(status, up.statusMessage, out);
  res.end(bytes);
}

// A proxied page asked for a path that escaped rewriting (e.g. "/api" instead of "/~/https/site/api").
// Send it to the right site based on the page that asked. Returns false if it isn't one.
function handleEscaped(req, res) {
  const ref = referrerTarget(req);
  if (!ref) return false;
  let target;
  try {
    target = new URL(req.url, ref.origin);
  } catch {
    return false;
  }
  res.writeHead(307, { location: C.encode(target), 'cache-control': 'no-store' });
  res.end();
  return true;
}

// The part of the privacy settings the page runtime needs.
const clientPrivacy = (privacy) => ({ fp: Boolean(privacy.fingerprint), cookies: Boolean(privacy.cookies), seed: privacy.seed >>> 0 });

// Workers get their settings from a tiny script (module workers can't run code before imports).
const workerConfigUrl = (privacy) => {
  const p = clientPrivacy(privacy);
  return `/c02/cfg.js?fp=${p.fp ? 1 : 0}&cookies=${p.cookies ? 1 : 0}&seed=${p.seed}`;
};

async function handleCookie(req, res, jar) {
  const params = new URL(req.url, 'http://x').searchParams;
  let target;
  try {
    target = new URL(params.get('url'));
    if (!/^https?:$/.test(target.protocol)) throw new Error();
  } catch {
    res.writeHead(400);
    return res.end();
  }
  if (req.method === 'POST') {
    const body = (await readAll(req, 16 * 1024)).toString('utf8');
    jar.setFromHeaders(target, body, { fromScript: true });
  }
  res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
  res.end(jar.visible(target));
}

module.exports = { handleProxy, handleEscaped, handleCookie, setDebug, clientPrivacy, BUILD };
