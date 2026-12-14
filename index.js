'use strict';
// c02-engine: a web proxy engine for Node. Plug it into any http server:
//
//   const http = require('node:http');
//   const { createEngine } = require('c02-engine');
//   const engine = createEngine();
//   const server = http.createServer(async (req, res) => {
//     if (await engine.handle(req, res)) return;
//     res.end('your own app here');
//   });
//   engine.attach(server); // WebSockets
//   server.listen(8080, '127.0.0.1');
//
// Then open http://localhost:8080/~/https/example.com/ (or build URLs with engine.encode()).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const C = require('./client/rewrite.js');
const { CookieJar, siteOf } = require('./lib/cookies');
const { handleProxy, handleEscaped, handleCookie, setDebug, BUILD } = require('./lib/proxy');
const { attachWebSockets } = require('./lib/websocket');
const { setAllowPrivate } = require('./lib/net');

const CLIENT_DIR = path.join(__dirname, 'client');
const CLIENT_FILES = new Set(['/c02/rewrite.js', '/c02/client.js', '/c02/sw.js']);

// Requests started by another website (Sec-Fetch-Site cross-site/same-site) are refused,
// unless they come from a proxied page (e.g. a sandboxed frame, whose origin is opaque).
// Without this, any website could read your proxied sites' cookies through the proxy.
function sameOriginRequest(req) {
  const site = req.headers['sec-fetch-site'];
  if (!site || site === 'same-origin' || site === 'none') return true;
  try {
    const ref = new URL(req.headers.referer);
    return ref.host === req.headers.host && ref.pathname.startsWith('/~');
  } catch {
    return false;
  }
}

// Keeps only the known privacy switches, as booleans.
function pickPrivacy(input) {
  const out = {};
  for (const key of ['fingerprint', 'cache', 'cookies']) if (typeof input[key] === 'boolean') out[key] = input[key];
  return out;
}

// Cookies that only hold a site's display settings, kept even with cookies off. Without
// YouTube's PREF, its dark-mode check reloads the page forever. Only the listed keys of the
// value survive (PREF's tz, your time zone, is dropped). Never add a cookie that holds an ID.
const SETTINGS_COOKIES = {
  'youtube.com': { PREF: /^(f\d+|hl|gl)$/ },
};

// The Set-Cookie values from `values` that SETTINGS_COOKIES allows for `url`, trimmed.
function settingsOnly(url, values) {
  const allowed = SETTINGS_COOKIES[siteOf(url.hostname)];
  if (!allowed) return [];
  const out = [];
  for (const header of [].concat(values || [])) {
    const [first, ...attrs] = String(header).split(';');
    const eq = first.indexOf('=');
    const name = first.slice(0, eq).trim();
    const keys = eq > 0 && Object.hasOwn(allowed, name) ? allowed[name] : null;
    if (!keys) continue;
    const value = first
      .slice(eq + 1)
      .trim()
      .split('&')
      .filter((pair) => keys.test(pair.split('=')[0]))
      .join('&');
    if (value) out.push([`${name}=${value}`, ...attrs].join(';'));
  }
  return out;
}

const deny = (res, status, text) => {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8' });
  res.end(text);
  return true;
};

/**
 * Creates a proxy engine.
 *
 * @param {object} [options]
 * @param {import('./lib/shield').Shield|null} [options.shield] Ad blocker from `c02-engine/shield`.
 * @param {string[]} [options.hosts] Host headers to accept, e.g. ['localhost:8080']. Set this when
 *   you listen on a loopback address: it stops DNS-rebinding attacks. Default: accept any.
 * @param {boolean} [options.allowPrivate] Allow targets on this machine or the local network.
 *   Off by default so pages can't reach your router or local services. Applies process-wide.
 * @param {boolean} [options.trustProxy] Trust X-Forwarded-Proto/Host from a reverse proxy.
 * @param {boolean} [options.debug] Log failed and blocked requests.
 * @param {CookieJar} [options.jar] Cookie jar to use (default: a new in-memory jar).
 * @param {object} [options.privacy] Privacy modes. Defaults are the most private:
 * @param {boolean} [options.privacy.fingerprint=true] Block fingerprinting: canvas, WebGL and audio
 *   readouts get per-site noise, and hardware, screen, language and client-hint details are made
 *   generic.
 * @param {boolean} [options.privacy.cache=false] Let the browser cache proxied sites.
 * @param {boolean} [options.privacy.cookies=false] Let proxied sites set and read cookies.
 */
function createEngine(options = {}) {
  const jar = options.jar || new CookieJar();
  const shield = options.shield || null;
  const privacy = {
    fingerprint: true,
    cache: false,
    cookies: false,
    ...pickPrivacy(options.privacy || {}),
    // Per-run seed for fingerprint noise: stable while the server runs, new after a restart.
    seed: crypto.randomInt(1, 2 ** 31),
    revision: 0,
  };
  // With cookies off, the jar is never read or written. Only a few settings-only cookies
  // (see SETTINGS_COOKIES) go to a jar of their own, so sites like YouTube don't reload forever.
  const settingsJar = new CookieJar();
  const cookies = {
    header: (...a) => (privacy.cookies ? jar : settingsJar).header(...a),
    visible: (...a) => (privacy.cookies ? jar : settingsJar).visible(...a),
    setFromHeaders: (url, values, opts) => {
      if (privacy.cookies) jar.setFromHeaders(url, values, opts);
      else settingsJar.setFromHeaders(url, settingsOnly(url, values), opts);
    },
  };
  function setPrivacy(changes) {
    const next = pickPrivacy(changes || {});
    if (next.cookies === false) jar.clear();
    Object.assign(privacy, next);
    privacy.revision++;
    return getPrivacy();
  }
  const getPrivacy = () => ({ fingerprint: privacy.fingerprint, cache: privacy.cache, cookies: privacy.cookies });
  const hosts = options.hosts ? new Set(options.hosts.map((h) => String(h).toLowerCase())) : null;
  if (options.allowPrivate !== undefined) setAllowPrivate(options.allowPrivate);
  if (options.debug !== undefined) setDebug(options.debug);

  const hostOf = (req) => String((options.trustProxy && req.headers['x-forwarded-host']) || req.headers.host || '').toLowerCase();
  const originOf = (req) => {
    const forwarded = options.trustProxy && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
    const proto = forwarded === 'https' || forwarded === 'http' ? forwarded : req.socket.encrypted ? 'https' : 'http';
    return `${proto}://${hostOf(req)}`;
  };
  const hostAllowed = (req) => !hosts || hosts.has(hostOf(req));

  function serveClientFile(req, res, pathname) {
    const file = path.join(CLIENT_DIR, path.basename(pathname));
    const headers = {
      'content-type': 'text/javascript; charset=utf-8',
      'x-content-type-options': 'nosniff',
      // Versioned URLs (?v=<build>) never change; plain ones revalidate.
      'cache-control': req.url.includes('?v=') ? 'public, max-age=31536000, immutable' : 'no-cache',
    };
    if (pathname === '/c02/sw.js') headers['service-worker-allowed'] = '/';
    res.writeHead(200, headers);
    if (req.method === 'HEAD') res.end();
    else fs.createReadStream(file).pipe(res);
    return true;
  }

  // GET /c02/privacy -> {fingerprint, cache, cookies}; POST the same shape (any subset) to change it.
  async function handlePrivacy(req, res) {
    if (req.method === 'POST') {
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 1024) break;
      }
      try {
        setPrivacy(JSON.parse(body));
      } catch {
        res.writeHead(400);
        res.end();
        return true;
      }
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(getPrivacy()));
    return true;
  }

  // Settings for workers, loaded before the runtime: /c02/cfg.js?fp=1&cookies=0&seed=123
  function serveWorkerConfig(req, res) {
    const q = new URL(req.url, 'http://x').searchParams;
    const p = { fp: q.get('fp') !== '0', cookies: q.get('cookies') === '1', seed: Number(q.get('seed')) >>> 0 };
    res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(`self.__c02cfg=Object.assign(self.__c02cfg||{},{privacy:${JSON.stringify(p)}});`);
    return true;
  }

  // GET /c02/shield?page=<url>  -> Shield state for that page
  // POST /c02/shield?page=<url> -> body {"enabled": bool} or {"siteEnabled": bool}
  async function handleShield(req, res) {
    const page = new URL(req.url, 'http://x').searchParams.get('page') || '';
    if (req.method === 'POST') {
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 4096) break;
      }
      try {
        const change = JSON.parse(body);
        if (typeof change.enabled === 'boolean') shield.enabled = change.enabled;
        if (typeof change.siteEnabled === 'boolean') {
          const host = new URL(page).hostname;
          if (change.siteEnabled) shield.allowed.delete(host);
          else shield.allowed.add(host);
        }
        shield.saveSettings();
      } catch {
        res.writeHead(400);
        res.end();
        return true;
      }
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(shield.state(page)));
    return true;
  }

  /**
   * Handles a request if it belongs to the proxy. Resolves to true when it did, false when the
   * request is yours (your own pages, assets and APIs).
   */
  async function handle(req, res) {
    const { pathname } = new URL(req.url, 'http://x');
    const ours = pathname.startsWith('/~') || pathname.startsWith('/c02/');
    req.c02Origin = originOf(req);
    if (!ours) {
      // A proxied page asked for a root-relative path that escaped rewriting: send it on.
      return hostAllowed(req) && sameOriginRequest(req) ? handleEscaped(req, res) : false;
    }
    if (!hostAllowed(req)) return deny(res, 421, 'Unknown host');
    if (CLIENT_FILES.has(pathname) && (req.method === 'GET' || req.method === 'HEAD')) return serveClientFile(req, res, pathname);
    if (pathname === '/c02/cfg.js') return serveWorkerConfig(req, res);
    if (!sameOriginRequest(req)) return deny(res, 403, 'This proxy only accepts requests from its own pages.');
    if (pathname.startsWith('/~')) {
      await handleProxy(req, res, cookies, shield, privacy);
      return true;
    }
    if (pathname === '/c02/cookie') {
      await handleCookie(req, res, cookies);
      return true;
    }
    if (pathname === '/c02/privacy') return handlePrivacy(req, res);
    if (pathname === '/c02/shield' && shield) return handleShield(req, res);
    return false;
  }

  /** Adds the WebSocket bridge (/c02/ws) to an http server. Other upgrade paths are left alone. */
  function attach(server) {
    attachWebSockets(server, cookies, (req) => {
      if (!hostAllowed(req)) return false;
      req.c02Origin = originOf(req);
      const origin = req.headers.origin;
      return origin === req.c02Origin || (origin === 'null' && sameOriginRequest(req));
    });
    return server;
  }

  return {
    handle,
    attach,
    jar,
    shield,
    get privacy() {
      return getPrivacy();
    },
    setPrivacy,
    build: BUILD,
    encode: (url, kind) => C.encode(url, kind),
    decode: (url) => C.decodeURL(url),
  };
}

module.exports = {
  createEngine,
  CookieJar,
  encode: (url, kind) => C.encode(url, kind),
  decodePath: C.decodePath,
  rewriteHTML: C.rewriteHTML,
  rewriteCSS: C.rewriteCSS,
  rewriteJS: C.rewriteJS,
  rewriteUrl: C.rewriteUrl,
  BUILD,
};
