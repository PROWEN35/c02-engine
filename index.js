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
const { handleProxy, handleEscaped, handleCookie, setDebug, setMemoLimit, clearMemo, newSecurityState, BUILD } = require('./lib/proxy');
const { Extensions } = require('./lib/extensions');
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

// Settings endpoints (/c02/privacy, /c02/security, /c02/shield) only take requests from your
// own pages, never from a proxied page: every proxied site shares this origin, so a site that
// slipped past the runtime could otherwise turn your protections off.
function shellRequest(req) {
  try {
    const ref = new URL(req.headers.referer);
    return ref.origin === req.c02Origin && !ref.pathname.startsWith('/~');
  } catch {
    return false;
  }
}

// Keeps only the given boolean switches.
const pick = (keys) => (input) => {
  const out = {};
  for (const key of keys) if (input && typeof input[key] === 'boolean') out[key] = input[key];
  return out;
};
const PRIVACY_KEYS = ['fingerprint', 'cache', 'cookies'];
const SECURITY_KEYS = ['httpsOnly', 'permissions', 'cleanLinks', 'downloads', 'redirects'];
const pickPrivacy = pick(PRIVACY_KEYS);
const pickSwitches = pick(SECURITY_KEYS);
// Security switches, plus permissionSites: hostnames you let use camera, mic and location.
function pickSecurity(input) {
  const out = pickSwitches(input);
  if (input && Array.isArray(input.permissionSites)) {
    const hosts = input.permissionSites.filter((h) => typeof h === 'string' && /^[a-z0-9.-]{1,253}$/i.test(h));
    out.permissionSites = new Set(hosts.slice(0, 200).map((h) => h.toLowerCase()));
  }
  return out;
}

// The request body as UTF-8 text, decoded once at the end so characters split across chunks
// stay whole. Past `limit` bytes it stops reading (the caller's parse then fails).
async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    chunks.push(chunk);
    size += chunk.length;
    if (size > limit) break;
  }
  return Buffer.concat(chunks).toString('utf8');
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
 * @param {object} [options.security] Security switches, all on by default:
 * @param {boolean} [options.security.httpsOnly=true] Open http:// sites over https:// when possible.
 * @param {boolean} [options.security.permissions=true] Block camera, microphone, location,
 *   notifications and similar permissions for proxied sites.
 * @param {boolean} [options.security.cleanLinks=true] Remove tracking parameters (utm_*, fbclid...).
 * @param {boolean} [options.security.downloads=true] Warn before downloading files that can run programs.
 * @param {boolean} [options.security.redirects=true] Ask before a page sends you to another site
 *   on its own (script redirects, auto-submitted forms, meta refresh), without a click.
 * @param {string} [options.extensionsFile] Where extensions (userscripts and userstyles) are kept
 *   between runs. Without it they last until the process stops.
 * @param {number} [options.rewriteMemory=32] MB of rewritten scripts and styles to remember, so
 *   big bundles aren't rewritten on every page load. 0 turns it off.
 * @param {string[]} [options.security.permissionSites=[]] Hostnames that may use camera, microphone,
 *   location and notifications even while `permissions` blocks them everywhere else.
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
    // Whether pages on this URL need document.cookie synced with the server at all.
    active: (url) => privacy.cookies || Boolean(SETTINGS_COOKIES[siteOf(url.hostname)]),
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
  // Forgets what sites left on the server: cookies (and the settings cookies kept with cookies
  // off) and remembered rewrites. Storage in the browser is cleared by the page that asks.
  function clearSiteData() {
    jar.clear();
    settingsJar.clear();
    clearMemo();
    privacy.revision++;
  }

  const security = {
    httpsOnly: true,
    permissions: true,
    cleanLinks: true,
    downloads: true,
    redirects: true,
    permissionSites: new Set(),
    ...pickSecurity(options.security),
    ...newSecurityState(),
  };
  const getSecurity = () => ({
    ...Object.fromEntries(SECURITY_KEYS.map((key) => [key, security[key]])),
    permissionSites: [...security.permissionSites],
  });
  function setSecurity(changes) {
    Object.assign(security, pickSecurity(changes));
    privacy.revision++; // pages carry the permissions switch, so cached ones go stale
    return getSecurity();
  }
  const extensions = new Extensions({ file: options.extensionsFile });
  function setExtensions(list) {
    extensions.set(list);
    privacy.revision++; // cached pages carry the old extensions
    return extensions.list;
  }
  if (options.rewriteMemory !== undefined) setMemoLimit(options.rewriteMemory);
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
  // GET /c02/security -> {httpsOnly, permissions, cleanLinks, downloads}; POST works the same way.
  async function handleSettings(req, res, get, set) {
    if (req.method === 'POST') {
      try {
        set(JSON.parse(await readBody(req, 1024)));
      } catch {
        res.writeHead(400);
        res.end();
        return true;
      }
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(get()));
    return true;
  }

  // GET /c02/extensions -> the list; POST a full list (JSON array) to replace it.
  async function handleExtensions(req, res) {
    if (req.method === 'POST') {
      const body = await readBody(req, 6 * 1024 * 1024);
      try {
        setExtensions(JSON.parse(body));
      } catch {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Not a valid extension list.');
        return true;
      }
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(extensions.list));
    return true;
  }

  // POST /c02/clear: Clear site data. Also tells the browser to drop its HTTP cache of this
  // origin (only proxied sites use it; your own pages' storage is left alone).
  function handleClear(req, res) {
    if (req.method !== 'POST') return deny(res, 405, 'Use POST.');
    clearSiteData();
    res.writeHead(204, { 'clear-site-data': '"cache"', 'cache-control': 'no-store' });
    res.end();
    return true;
  }

  // POST /c02/allow, from the engine's own warning pages: "Continue over HTTP" and "Download
  // anyway". It acts on the page that sent it (the Referer), so a page can only allow itself.
  async function handleAllow(req, res) {
    const what = new URLSearchParams(await readBody(req, 256)).get('what');
    let page = null;
    try {
      const ref = new URL(req.headers.referer);
      const d = ref.origin === req.c02Origin ? C.decodePath(ref.pathname + ref.search) : null;
      if (d) page = new URL(d.url);
    } catch {}
    if (req.method !== 'POST' || !page) return deny(res, 400, 'Nothing to allow.');
    if (what === 'download') {
      security.downloadsAllowed.set(page.href, Date.now() + 60 * 1000);
      if (security.downloadsAllowed.size > 100) security.downloadsAllowed.delete(security.downloadsAllowed.keys().next().value);
    } else if (what === 'http') {
      security.httpHosts.add(page.hostname);
      page.protocol = 'http:';
    } else {
      return deny(res, 400, 'Nothing to allow.');
    }
    res.writeHead(303, { location: C.encode(page.href), 'cache-control': 'no-store' });
    res.end();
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
      await handleProxy(req, res, cookies, shield, privacy, security, extensions);
      return true;
    }
    if (pathname === '/c02/cookie') {
      await handleCookie(req, res, cookies);
      return true;
    }
    if (pathname === '/c02/allow') return handleAllow(req, res);
    const settings =
      pathname === '/c02/privacy' ||
      pathname === '/c02/security' ||
      pathname === '/c02/extensions' ||
      pathname === '/c02/clear' ||
      (pathname === '/c02/shield' && shield);
    if (settings && !shellRequest(req)) return deny(res, 403, 'Settings can only be changed from your own pages.');
    if (pathname === '/c02/privacy') return handleSettings(req, res, getPrivacy, setPrivacy);
    if (pathname === '/c02/security') return handleSettings(req, res, getSecurity, setSecurity);
    if (pathname === '/c02/extensions') return handleExtensions(req, res);
    if (pathname === '/c02/clear') return handleClear(req, res);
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
    get security() {
      return getSecurity();
    },
    setSecurity,
    get extensions() {
      return extensions.list;
    },
    setExtensions,
    clearSiteData,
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
