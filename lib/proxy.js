'use strict';
// HTTP side of the C02 engine: fetches /~/... URLs from the real site, translates headers
// and cookies, and rewrites HTML, CSS and JavaScript on the way back.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const C = require('../client/rewrite.js');
const { request, decoded, readAll, BlockedError } = require('./net');
const { sameSite, siteOf } = require('./cookies');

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

// Rewritten scripts and styles are remembered by their content, so a site's big bundles
// (YouTube's main script is 8 MB, about 100 ms to rewrite) aren't rewritten on every page
// load. The site is still fetched every time; only the rewrite is skipped. Entries are kept
// per top-level site, like Chrome's partitioned cache, so one site can't time another's.
const MEMO_MIN = 32 * 1024; // smaller files rewrite faster than they hash
let MEMO_MAX = 32 * 1024 * 1024; // characters of rewritten output kept in memory
// Forgets every remembered rewrite (Clear site data).
function clearMemo() {
  rewriteMemo.clear();
  memoSize = 0;
}
// createEngine({ rewriteMemory }) in MB; 0 turns remembering off.
function setMemoLimit(mb) {
  MEMO_MAX = Math.max(0, Number(mb) || 0) * 1024 * 1024;
  while (memoSize > MEMO_MAX && rewriteMemo.size) {
    const [oldKey, oldOut] = rewriteMemo.entries().next().value;
    rewriteMemo.delete(oldKey);
    memoSize -= oldOut.length;
  }
}
const rewriteMemo = new Map();
let memoSize = 0;
function memoRewrite(kind, partition, text, base, rewrite) {
  if (text.length < MEMO_MIN || !MEMO_MAX) return rewrite();
  const hash = crypto.createHash('sha1').update(text).digest('base64');
  const key = `${kind}|${partition}|${kind === 'css' ? base : ''}|${hash}`;
  const hit = rewriteMemo.get(key);
  if (hit !== undefined) {
    rewriteMemo.delete(key); // most recently used goes last
    rewriteMemo.set(key, hit);
    return hit;
  }
  const out = rewrite();
  if (out.length > MEMO_MAX / 4) return out;
  rewriteMemo.set(key, out);
  memoSize += out.length;
  while (memoSize > MEMO_MAX) {
    const [oldKey, oldOut] = rewriteMemo.entries().next().value;
    rewriteMemo.delete(oldKey);
    memoSize -= oldOut.length;
  }
  return out;
}

const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// A page from the engine itself (errors and warnings). Its forms post to /c02/allow.
function sendPage(res, status, title, html) {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'same-origin' });
  res.end(`<!doctype html><meta charset="utf-8"><title>${escapeHtml(title)}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b10;color:#e8e8ec;font:15px/1.6 system-ui,sans-serif}
main{max-width:520px;padding:24px}h1{font-size:20px;margin:0 0 8px}p{color:#9a9aa6;margin:0 0 6px}code{color:#c8b8ff;word-break:break-all}
form{margin-top:18px}button{font:inherit;color:#e8e8ec;background:#24242e;border:1px solid #3a3a48;border-radius:8px;padding:7px 14px;cursor:pointer}
button:hover{background:#2e2e3a}</style>
<main>${html}</main>`);
}

const allowForm = (what, label) =>
  `<form method="post" action="/c02/allow"><input type="hidden" name="what" value="${what}"><button type="submit">${escapeHtml(label)}</button></form>`;

function sendError(res, status, message, dest, target) {
  if (res.headersSent) return res.destroy();
  if (NAVIGATION_DESTS.has(dest)) {
    sendPage(res, status, "Can't load page", `<h1>Can't load this page</h1><p>${escapeHtml(message)}</p>${target ? `<p><code>${escapeHtml(target)}</code></p>` : ''}`);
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

// ---------------------------------------------------------------- security
const newSecurityState = () => ({ httpHosts: new Set(), upgraded: new Map(), downloadsAllowed: new Map() });
const DEFAULT_SECURITY = { httpsOnly: true, permissions: true, cleanLinks: true, downloads: true, redirects: true, permissionSites: new Set(), ...newSecurityState() };

// Meta refresh to another site is held back: the tag becomes http-equiv="c02-refresh", which
// browsers ignore, and the page runtime follows it only after you agree.
const META_REFRESH = /<meta\b[^>]*?\bhttp-equiv\s*=\s*(["']?)refresh\1[^>]*>/gi;
const refreshUrl = (value) => {
  const m = /url\s*=\s*['"]?([^'"]+)/i.exec(String(value || ''));
  return m ? m[1].trim() : '';
};
function otherSite(url, target) {
  try {
    const d = C.decodePath(url);
    const u = d ? new URL(d.url) : new URL(url, target);
    return /^https?:$/.test(u.protocol) && siteOf(u.hostname) !== siteOf(target.hostname);
  } catch {
    return false;
  }
}
function holdCrossSiteRefresh(html, target) {
  return html.replace(META_REFRESH, (tag) => {
    const content = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
    const url = refreshUrl(content ? content[1] ?? content[2] ?? content[3] : '');
    if (!url || !otherSite(url, target)) return tag;
    return tag.replace(/(\bhttp-equiv\s*=\s*)(["']?)refresh\2/i, '$1"c02-refresh"');
  });
}

// Permissions stay blocked unless you allowed this exact host (e.g. meet.google.com).
const permissionsBlocked = (security, url) => Boolean(security.permissions) && !(security.permissionSites && security.permissionSites.has(url.hostname));

// Every proxied site shares one browser origin, so a permission given to one site would go to
// all of them. These stay off for proxied pages. Fullscreen, autoplay, gamepad and
// clipboard-write stay on: video and games need them.
const PERMISSIONS_POLICY = [
  'geolocation', 'camera', 'microphone', 'display-capture', 'midi', 'usb', 'serial', 'hid', 'bluetooth',
  'payment', 'idle-detection', 'clipboard-read', 'local-fonts', 'window-management', 'otp-credentials',
  'publickey-credentials-create', 'browsing-topics', 'interest-cohort', 'attribution-reporting',
].map((f) => `${f}=()`).join(', ');

// Link-tracking parameters removed from addresses you open.
const TRACKING_PARAMS = /^(utm_\w+|fbclid|gclid|gclsrc|dclid|gbraid|wbraid|msclkid|mc_cid|mc_eid|igshid|igsh|yclid|twclid|ttclid|li_fat_id|_hsenc|_hsmi|mkt_tok|oly_anon_id|oly_enc_id|vero_id|vero_conv|rb_clickid|s_cid|_gl)$/i;
const SITE_TRACKING_PARAMS = { 'youtube.com': /^si$/, 'youtu.be': /^si$/ };

// The URL without tracking parameters, or null if it has none.
function withoutTrackingParams(url) {
  if (url.search.length < 2) return null;
  const extra = SITE_TRACKING_PARAMS[siteOf(url.hostname)];
  const pairs = url.search.slice(1).split('&');
  const kept = pairs.filter((pair) => {
    let key = pair.split('=')[0];
    try {
      key = decodeURIComponent(key.replace(/\+/g, ' '));
    } catch {}
    return !(TRACKING_PARAMS.test(key) || (extra && extra.test(key)));
  });
  if (kept.length === pairs.length) return null;
  const next = new URL(url.href);
  next.search = kept.length ? '?' + kept.join('&') : '';
  return next;
}

// http:// addresses that HTTPS-only mode tries over https:// first. Addresses with a port,
// IP addresses and local names are left alone, and so are sites you chose to open over HTTP.
const upgradable = (url, security) =>
  url.protocol === 'http:' &&
  !url.port &&
  url.hostname.includes('.') &&
  !/^[\d.]+$/.test(url.hostname) &&
  !url.hostname.startsWith('[') &&
  !/\.(local|localhost|internal|lan|home\.arpa)$/i.test(url.hostname) &&
  !security.httpHosts.has(url.hostname);

const UPGRADE_MEMORY = 2 * 60 * 1000;
function rememberUpgrade(security, host) {
  security.upgraded.set(host, Date.now());
  if (security.upgraded.size > 500) security.upgraded.delete(security.upgraded.keys().next().value);
}
const recentlyUpgraded = (security, host) => Date.now() - (security.upgraded.get(host) || 0) < UPGRADE_MEMORY;

function sendHttpsFallback(res, target, why) {
  sendPage(
    res,
    200,
    'Not secure',
    `<h1>This site doesn't offer a secure connection</h1><p>${escapeHtml(why)}</p>
<p>Over HTTP, anyone on your network can see and change what you send and receive. Don't sign in or enter personal details.</p>
<p><code>${escapeHtml(target.hostname)}</code></p>${allowForm('http', 'Continue over HTTP')}`
  );
}

// Files that can run programs or install software, by platform. Disk images are milder: they
// only hold files, but those are often installers.
const RISKY_FILES = [
  {
    os: 'Windows',
    risk: 'program, installer or script',
    ext: ['exe', 'msi', 'msix', 'msixbundle', 'appx', 'appxbundle', 'bat', 'cmd', 'com', 'scr', 'pif', 'cpl', 'ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'hta', 'lnk', 'url', 'reg'],
  },
  { os: 'macOS', risk: 'app, installer or script', ext: ['dmg', 'pkg', 'mpkg', 'app', 'command'] },
  { os: 'Linux', risk: 'package, app or script', ext: ['deb', 'rpm', 'appimage', 'sh', 'run', 'bin'] },
  { os: 'ChromeOS, Android or any system', risk: 'extension, app or Java program', ext: ['crx', 'apk', 'xapk', 'aab', 'jar'] },
  { os: 'any system', risk: 'disk image', ext: ['iso', 'img', 'vhd', 'vhdx'], mild: true },
];
const RISKY_BY_EXT = new Map(RISKY_FILES.flatMap((kind) => kind.ext.map((ext) => [ext, kind])));

// MIME types of those files, for downloads whose name has no extension.
const RISKY_TYPES = new Map([
  ['application/x-msdownload', 'exe'],
  ['application/x-msdos-program', 'exe'],
  ['application/vnd.microsoft.portable-executable', 'exe'],
  ['application/x-msi', 'msi'],
  ['application/x-ms-installer', 'msi'],
  ['application/x-apple-diskimage', 'dmg'],
  ['application/vnd.apple.installer+xml', 'pkg'],
  ['application/vnd.debian.binary-package', 'deb'],
  ['application/x-debian-package', 'deb'],
  ['application/x-rpm', 'rpm'],
  ['application/x-redhat-package-manager', 'rpm'],
  ['application/x-sh', 'sh'],
  ['application/x-shellscript', 'sh'],
  ['application/x-executable', 'bin'],
  ['application/x-elf', 'bin'],
  ['application/x-chrome-extension', 'crx'],
  ['application/vnd.android.package-archive', 'apk'],
  ['application/java-archive', 'jar'],
  ['application/x-java-archive', 'jar'],
  ['application/x-iso9660-image', 'iso'],
]);

// Shown in the page instead of saved, unless the site sends it as an attachment.
const SHOWN_TYPES = /^(text\/|image\/|video\/|audio\/|application\/(json|xml|xhtml\+xml|javascript|pdf)$)/;
// Direction marks can disguise a name ("invoice<RLO>fdp.exe" displays as "invoiceexe.pdf").
const BIDI_MARKS = /[‎‏‪-‮⁦-⁩]/g;
// A harmless-looking extension in front of the real one ("invoice.pdf.exe").
const DECOY_EXT = /\.(pdf|docx?|xlsx?|pptx?|txt|rtf|csv|jpe?g|png|gif|webp|mp3|mp4|mov|zip)\.[a-z0-9]+$/i;

// File name from Content-Disposition: filename* (RFC 5987, UTF-8) wins over filename.
function dispositionName(disposition) {
  const star = /filename\*\s*=\s*[^']*'[^']*'([^;]+)/i.exec(disposition);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim());
    } catch {}
  }
  const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(disposition);
  if (quoted) return quoted[1].replace(/\\(.)/g, '$1');
  const bare = /filename\s*=\s*([^;]+)/i.exec(disposition);
  return bare ? bare[1].trim() : '';
}

// The last path segment, without direction marks or trailing dots and spaces (Windows drops
// those, so "setup.exe." and "setup.exe " still run as .exe).
const cleanName = (name) =>
  String(name || '')
    .split(/[\\/]/)
    .pop()
    .replace(BIDI_MARKS, '')
    .replace(/[.\s]+$/, '')
    .slice(0, 200);
const extOf = (name) => {
  const m = /\.([a-z0-9]{1,12})$/i.exec(name);
  return m ? m[1].toLowerCase() : '';
};

// What this response downloads, if it can run programs or install software:
// { name, ext, os, risk, mild, decoy }. null for everything else.
function riskyDownload(target, headers) {
  const disposition = String(headers['content-disposition'] || '');
  const attachment = /^\s*attachment/i.test(disposition);
  const ctype = String(headers['content-type'] || '').toLowerCase().split(';')[0].trim();
  if (!attachment && SHOWN_TYPES.test(ctype)) return null;
  // The browser saves the file under the Content-Disposition name when there is one, so the URL
  // only counts without it. target.pathname never includes ?query or #hash.
  let path = target.pathname;
  try {
    path = decodeURIComponent(path);
  } catch {}
  const name = cleanName(dispositionName(disposition)) || cleanName(path);
  let ext = extOf(name);
  if (!RISKY_BY_EXT.has(ext)) ext = RISKY_TYPES.get(ctype) || '';
  const kind = RISKY_BY_EXT.get(ext);
  if (!kind) return null;
  return { name: name || `download.${ext}`, ext, os: kind.os, risk: kind.risk, mild: Boolean(kind.mild), decoy: DECOY_EXT.test(name) };
}

function takeAllowedDownload(security, href) {
  const until = security.downloadsAllowed.get(href);
  security.downloadsAllowed.delete(href);
  return Boolean(until && until > Date.now());
}

function sendDownloadWarning(res, file, target) {
  const decoy = file.decoy
    ? `<p><b>Watch out:</b> the name ends in <code>.${escapeHtml(file.ext)}</code> though it looks like another kind of file. This is a common trick.</p>`
    : '';
  sendPage(
    res,
    200,
    'Download blocked',
    `<h1>${file.mild ? 'This disk image can hold programs' : 'This file can run programs on your computer'}</h1>
<p>C02 stopped <code>${escapeHtml(file.name)}</code> from <code>${escapeHtml(target.hostname)}</code>.</p>
<p>Type: ${escapeHtml(file.os)} ${escapeHtml(file.risk)} (<code>.${escapeHtml(file.ext)}</code>)</p>${decoy}
<p>${file.mild ? 'Disk images often contain installers.' : 'Files like this can install malware.'} Only download it if you trust this site and meant to get it.</p>${allowForm('download', 'Download anyway')}`
  );
}

async function handleProxy(req, res, jar, shield, privacy = DEFAULT_PRIVACY, security = DEFAULT_SECURITY, extensions = null) {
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
  const ref = referrerTarget(req);

  // ---- security: navigations are redirected to the cleaned and https:// address
  if (navigation && req.method === 'GET') {
    let next = security.cleanLinks ? withoutTrackingParams(target) : null;
    if (security.httpsOnly && upgradable(next || target, security)) {
      next = new URL((next || target).href);
      next.protocol = 'https:';
      rememberUpgrade(security, next.hostname);
    }
    if (next) {
      res.writeHead(307, { location: C.encode(next.href, kind), 'cache-control': 'no-store', 'referrer-policy': 'same-origin' });
      return res.end();
    }
  } else if (security.httpsOnly && upgradable(target, security) && !(ref && ref.protocol === 'http:')) {
    // Insecure files on a secure page load over https://, like Chrome's mixed content upgrade.
    target = new URL(target.href);
    target.protocol = 'https:';
  }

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

  const shell = !ref && fromShell(req);

  // ---- Shield (uBlock Origin lists)
  if (shield && shield.engine) {
    const verdict = shield.check(target.href, ref ? ref.href : null, dest || (navigation ? 'document' : ''));
    if (verdict && verdict.redirect) {
      const { type, body } = redirectBody(verdict.redirect);
      res.writeHead(200, { 'content-type': type, 'content-length': body.length, 'cache-control': 'no-store', 'x-c02-blocked': 'redirect' });
      return res.end(body);
    }
    if (verdict && navigation) {
      return sendError(res, 403, "Shield blocked this page. It's on uBlock Origin's lists of ads, trackers or harmful sites. Turn Shield off for this site to open it anyway.", dest || 'document', target.href);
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
    if (!blocked && navigation && target.protocol === 'https:' && recentlyUpgraded(security, target.hostname)) {
      return sendHttpsFallback(res, new URL(target.href), `The secure (https://) version of this site didn't answer: ${errorMessage(err, target)}`);
    }
    return sendError(res, blocked ? 403 : 502, errorMessage(err, target), dest || (navigation ? 'document' : ''), target.href);
  }

  // ---- response headers
  const status = up.statusCode;
  if (DEBUG && status >= 400) console.log(`[c02] ${status} ${req.method} ${dest || '-'} ${target.href.slice(0, 160)}`);
  if (up.headers['set-cookie']) jar.setFromHeaders(target, up.headers['set-cookie']);
  if (security.httpsOnly && navigation && target.protocol === 'https:' && status >= 300 && status < 400 && up.headers.location) {
    // The secure site sends you back to http:// on the same host, which would loop forever.
    let back = null;
    try {
      back = new URL(up.headers.location, target);
    } catch {}
    if (back && back.protocol === 'http:' && back.hostname === target.hostname && upgradable(back, security)) {
      up.resume();
      return sendHttpsFallback(res, target, 'Its secure (https://) address sends you back to the insecure one.');
    }
  }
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

  // Links opened from a proxied page never leak which page you were on.
  out['referrer-policy'] = 'same-origin';

  if (security.downloads && status === 200 && req.method === 'GET' && NAVIGATION_DESTS.has(dest || (navigation ? 'document' : ''))) {
    const file = riskyDownload(target, up.headers);
    if (file && !takeAllowedDownload(security, target.href)) {
      up.resume();
      abort.abort();
      return sendDownloadWarning(res, file, target);
    }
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
  const partition = siteOf((ref || target).hostname);
  let body;
  let type;
  if (rewrite === 'html') {
    const runtimePrivacy = clientPrivacy(privacy);
    const cookie = jar.visible(target); // the jar wrapper gives settings cookies only, with cookies off
    // With cookies off, most sites have nothing to sync, so document.cookie skips the server.
    const cookieSync = typeof jar.active === 'function' ? jar.active(target) : true;
    const blockPermissions = permissionsBlocked(security, target);
    const runtimeSecurity = { perms: blockPermissions, redirects: Boolean(security.redirects) };
    // A Refresh header to another site waits for you too, as a held meta tag.
    let heldRefresh = '';
    if (security.redirects && out.refresh && otherSite(refreshUrl(up.headers.refresh), target)) {
      heldRefresh = `<meta http-equiv="c02-refresh" content="${escapeHtml(out.refresh)}">`;
      delete out.refresh;
    }
    const srcdocInject = (base) => injection({ cookie, cookieSync, base, privacy: runtimePrivacy, security: runtimeSecurity });
    body = C.rewriteHTML(text, target.href, { inject: injection({ cookie, cookieSync, privacy: runtimePrivacy, security: runtimeSecurity }, shieldMarkup(shield, target.href) + heldRefresh + (extensions ? extensions.for(target) : '')), srcdocInject });
    if (security.redirects) body = holdCrossSiteRefresh(body, target);
    if (blockPermissions) out['permissions-policy'] = PERMISSIONS_POLICY;
    type = ctype.includes('xhtml') ? 'application/xhtml+xml' : 'text/html';
  } else if (rewrite === 'css') {
    body = memoRewrite('css', partition, text, target.href, () => C.rewriteCSS(text, target.href));
    type = 'text/css';
  } else if (rewrite === 'js') {
    body = memoRewrite('js', partition, text, '', () => C.rewriteJS(text));
    type = 'text/javascript';
  } else {
    const prelude =
      kind === 'mw'
        ? `import "${workerConfigUrl(privacy)}";import "/c02/rewrite.js?v=${BUILD}";import "/c02/client.js?v=${BUILD}";\n`
        : `importScripts("${workerConfigUrl(privacy)}","/c02/rewrite.js?v=${BUILD}","/c02/client.js?v=${BUILD}");\n`;
    body = prelude + memoRewrite('js', partition, text, '', () => C.rewriteJS(text));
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

module.exports = { handleProxy, handleEscaped, handleCookie, setDebug, setMemoLimit, clearMemo, clientPrivacy, newSecurityState, riskyDownload, BUILD };
