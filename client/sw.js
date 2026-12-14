/*
 * C02 service worker (scope /~/, so it controls proxied pages only).
 * Proxy URLs go straight to the server untouched. This worker only steps in for requests
 * that escaped rewriting: absolute URLs to other sites, and root paths like "/api" that
 * should have gone to the proxied site. Those get mapped back into /~/... URLs.
 */
importScripts('/c02/rewrite.js');
C02.origin = self.location.origin;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

// The real site behind a client (page or worker), or null.
async function clientTarget(event) {
  const id = event.clientId || event.resultingClientId;
  if (id) {
    const client = await self.clients.get(id);
    if (client) {
      const t = C02.decodeURL(client.url);
      if (t) return t;
    }
  }
  return event.request.referrer ? C02.decodeURL(event.request.referrer) : null;
}

async function remap(event, url, sameOrigin) {
  const req = event.request;
  let target;
  if (sameOrigin) {
    const base = await clientTarget(event);
    if (!base) return fetch(req);
    target = new URL(url.pathname + url.search + url.hash, base);
  } else {
    target = url;
  }
  const next = C02.encode(target);
  if (req.mode === 'navigate') return Response.redirect(next, 302);

  const headers = new Headers(req.headers);
  headers.set('x-c02-dest', req.destination || '');
  const init = {
    method: req.method,
    headers,
    mode: 'same-origin',
    credentials: 'same-origin',
    redirect: req.redirect === 'manual' ? 'manual' : 'follow',
    cache: req.cache === 'only-if-cached' ? 'default' : req.cache,
    referrer: req.referrer && req.referrer.startsWith(self.location.origin) ? req.referrer : undefined,
    signal: req.signal,
  };
  if (req.method !== 'GET' && req.method !== 'HEAD') init.body = await req.arrayBuffer();
  return fetch(next, init);
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin === self.location.origin) {
    if (url.pathname.startsWith('/~') || url.pathname.startsWith('/c02/')) return;
    event.respondWith(remap(event, url, true));
    return;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
  event.respondWith(remap(event, url, false));
});
