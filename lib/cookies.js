'use strict';
// Server-side cookie jar for proxied sites (RFC 6265 subset with SameSite).
// Every proxied site shares the proxy's own origin in the browser, so real cookies can't
// be kept apart there; the jar keeps them per site instead. It lives in memory only.

const MAX_COOKIES = 8000;

const TWO_PART_SUFFIX = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go']);

// Approximate registrable domain ("eTLD+1"), good enough for same-site checks.
function siteOf(hostname) {
  const parts = hostname.toLowerCase().split('.');
  if (parts.length <= 2 || /^[\d.]+$/.test(hostname) || hostname.includes(':')) return hostname.toLowerCase();
  const tld = parts[parts.length - 1];
  const second = parts[parts.length - 2];
  const take = tld.length === 2 && TWO_PART_SUFFIX.has(second) ? 3 : 2;
  return parts.slice(-take).join('.');
}

function sameSite(a, b) {
  return a.protocol === b.protocol && siteOf(a.hostname) === siteOf(b.hostname);
}

function defaultPath(pathname) {
  if (!pathname.startsWith('/')) return '/';
  const i = pathname.lastIndexOf('/');
  return i <= 0 ? '/' : pathname.slice(0, i);
}

function domainMatch(host, domain) {
  return host === domain || (host.endsWith('.' + domain) && !/^[\d.]+$/.test(host));
}

function pathMatch(reqPath, cookiePath) {
  if (reqPath === cookiePath) return true;
  if (!reqPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith('/') || reqPath[cookiePath.length] === '/';
}

class CookieJar {
  constructor() {
    this.store = new Map();
    this.counter = 0;
  }

  // Forgets every cookie.
  clear() {
    this.store.clear();
  }

  // Stores cookies from Set-Cookie header values (string or array) received for `url`.
  setFromHeaders(url, values, { fromScript = false } = {}) {
    for (const value of [].concat(values || [])) this.setOne(url, value, fromScript);
  }

  setOne(url, header, fromScript) {
    const parts = String(header).split(';');
    const first = parts.shift();
    const eq = first.indexOf('=');
    const name = eq < 0 ? '' : first.slice(0, eq).trim();
    const value = (eq < 0 ? first : first.slice(eq + 1)).trim();
    if (!name && !value) return;
    if (/[\x00-\x1f\x7f]/.test(name + value)) return;

    const host = url.hostname.toLowerCase();
    const cookie = {
      name,
      value,
      domain: host,
      hostOnly: true,
      path: defaultPath(url.pathname),
      expires: null,
      secure: false,
      httpOnly: false,
      sameSite: 'lax',
      created: ++this.counter,
    };
    for (const part of parts) {
      const i = part.indexOf('=');
      const key = (i < 0 ? part : part.slice(0, i)).trim().toLowerCase();
      const val = i < 0 ? '' : part.slice(i + 1).trim();
      if (key === 'domain' && val) {
        const d = val.replace(/^\./, '').toLowerCase();
        if (!d.includes('.') && d !== host) return; // refuse top-level domains
        if (!domainMatch(host, d)) return;
        cookie.domain = d;
        cookie.hostOnly = false;
      } else if (key === 'path') {
        cookie.path = val.startsWith('/') ? val : defaultPath(url.pathname);
      } else if (key === 'max-age') {
        const n = parseInt(val, 10);
        if (!Number.isNaN(n)) cookie.expires = Date.now() + n * 1000;
      } else if (key === 'expires' && cookie.expires === null) {
        const t = Date.parse(val);
        if (!Number.isNaN(t)) cookie.expires = t;
      } else if (key === 'secure') {
        cookie.secure = true;
      } else if (key === 'httponly') {
        cookie.httpOnly = true;
      } else if (key === 'samesite') {
        const v = val.toLowerCase();
        cookie.sameSite = v === 'none' || v === 'strict' ? v : 'lax';
      }
    }
    if (cookie.secure && url.protocol !== 'https:') return;
    if (fromScript && cookie.httpOnly) return;

    const key = `${cookie.domain}\t${cookie.path}\t${cookie.name}`;
    const existing = this.store.get(key);
    if (existing) {
      if (fromScript && existing.httpOnly) return;
      cookie.created = existing.created;
    }
    if (cookie.expires !== null && cookie.expires <= Date.now()) {
      this.store.delete(key);
      return;
    }
    this.store.set(key, cookie);
    if (this.store.size > MAX_COOKIES) {
      const oldest = [...this.store.entries()].sort((a, b) => a[1].created - b[1].created)[0];
      this.store.delete(oldest[0]);
    }
  }

  // Cookie header value for a request to `url`.
  // site: the requesting page's URL (null for typed navigations); topLevel: a document load.
  header(url, { site = null, topLevel = false, method = 'GET', script = false } = {}) {
    const host = url.hostname.toLowerCase();
    const now = Date.now();
    const crossSite = site ? !sameSite(site, url) : false;
    const safeMethod = method === 'GET' || method === 'HEAD';
    const list = [];
    for (const [key, c] of this.store) {
      if (c.expires !== null && c.expires <= now) {
        this.store.delete(key);
        continue;
      }
      if (c.hostOnly ? host !== c.domain : !domainMatch(host, c.domain)) continue;
      if (!pathMatch(url.pathname || '/', c.path)) continue;
      if (c.secure && url.protocol !== 'https:') continue;
      if (script && c.httpOnly) continue;
      if (crossSite) {
        if (c.sameSite === 'strict') continue;
        if (c.sameSite === 'lax' && !(topLevel && safeMethod)) continue;
      }
      list.push(c);
    }
    list.sort((a, b) => b.path.length - a.path.length || a.created - b.created);
    return list.map((c) => (c.name ? `${c.name}=${c.value}` : c.value)).join('; ');
  }

  // What document.cookie should show on a page at `url`.
  visible(url) {
    return this.header(url, { script: true });
  }
}

module.exports = { CookieJar, siteOf, sameSite };
