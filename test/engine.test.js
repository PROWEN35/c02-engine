'use strict';
// End-to-end: a real upstream site and a real engine server on loopback.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { WebSocketServer, WebSocket } = require('ws');
const { createEngine } = require('..');

const listen = (server) => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));

test('engine proxies, rewrites and guards requests', async (t) => {
  // The "site" being proxied.
  const site = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'sid=abc; Path=/; HttpOnly', 'x-frame-options': 'DENY', etag: '"v1"', 'cache-control': 'max-age=600' });
      return res.end('<html><head><title>t</title></head><body><a href="/next">n</a><script>window.x = location.pathname</script></body></html>');
    }
    if (req.url === '/style.css') {
      res.writeHead(200, { 'content-type': 'text/css' });
      return res.end('body{background:url(/bg.png)}');
    }
    if (req.url === '/echo-headers') {
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'tracker=1; Path=/' });
      return res.end(JSON.stringify(req.headers));
    }
    if (req.url === '/meta-away' || req.url === '/meta-home') {
      const to = req.url === '/meta-away' ? 'https://ads.example/x' : '/next';
      res.writeHead(200, { 'content-type': 'text/html', refresh: '5; url=https://other.example/' });
      return res.end(`<html><head><meta http-equiv="refresh" content="0; url=${to}"></head><body></body></html>`);
    }
    if (req.url === '/setup.exe') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      return res.end('MZ');
    }
    if (req.url === '/echo-cookie') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end(req.headers.cookie || '');
    }
    res.writeHead(404);
    res.end();
  });
  new WebSocketServer({ server: site }).on('connection', (ws) => ws.on('message', (m) => ws.send('echo:' + m)));
  const sitePort = await listen(site);
  const siteUrl = `http://127.0.0.1:${sitePort}`;

  let engine;
  const server = http.createServer(async (req, res) => {
    if (await engine.handle(req, res)) return;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('app');
  });
  const port = await listen(server);
  const base = `http://localhost:${port}`;
  engine = createEngine({ allowPrivate: true, hosts: [`localhost:${port}`] });
  engine.attach(server);
  t.after(() => {
    server.closeAllConnections();
    server.close();
    site.closeAllConnections();
    site.close();
  });

  const get = (path, headers = {}) => fetch(base + path, { headers, redirect: 'manual' });
  const page = engine.encode(siteUrl + '/');
  assert.equal(page, `/~/http/127.0.0.1:${sitePort}/`);

  await t.test('HTML is rewritten and the runtime injected', async () => {
    const res = await get(page, { 'sec-fetch-dest': 'document' });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-frame-options'), null);
    const html = await res.text();
    assert.match(html, /<script data-c02 src="\/c02\/client\.js\?v=/);
    assert.ok(html.includes(`href="/~/http/127.0.0.1:${sitePort}/next"`));
    assert.ok(html.includes('window.x = __c02$location.pathname'));
  });

  await t.test('CSS is rewritten', async () => {
    const res = await get(engine.encode(siteUrl + '/style.css'), { 'sec-fetch-dest': 'style' });
    assert.ok((await res.text()).includes(`url("/~/http/127.0.0.1:${sitePort}/bg.png")`));
  });

  await t.test('private by default: no cookies, no cache, no fingerprinting headers', async () => {
    assert.deepEqual(engine.privacy, { fingerprint: true, cache: false, cookies: false });
    const res = await get(engine.encode(siteUrl + '/echo-headers'), {
      'accept-language': 'de-DE,de;q=0.9',
      'sec-ch-ua-full-version-list': '"Chromium";v="140.0.7339.80"',
      'sec-ch-ua-platform-version': '"19.0.0"',
      'device-memory': '16',
      'if-none-match': 'W/"x"',
    });
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('etag'), null);
    const sent = await res.json();
    assert.equal(sent['accept-language'], 'en-US,en;q=0.9');
    assert.equal(sent['sec-ch-ua-full-version-list'], undefined);
    assert.equal(sent['sec-ch-ua-platform-version'], undefined);
    assert.equal(sent['device-memory'], undefined);
    assert.equal(sent['if-none-match'], undefined);
    const again = await (await get(engine.encode(siteUrl + '/echo-cookie'))).text();
    assert.equal(again, '', 'Set-Cookie from the site was not kept');
    const html = await (await get(page, { 'sec-fetch-dest': 'document' })).text();
    assert.match(html, /"privacy":\{"fp":true,"cookies":false,"seed":\d+\}/);
  });

  await t.test('with cookies off, only settings cookies are kept', async () => {
    const yt = '/c02/cookie?url=' + encodeURIComponent('https://www.youtube.com/watch');
    const post = (body) => fetch(base + yt, { method: 'POST', body }).then((r) => r.text());
    assert.equal(await post('PREF=f6=400&tz=America.Chicago&f7=100; path=/; domain=.youtube.com'), 'PREF=f6=400&f7=100');
    assert.equal(await post('VISITOR_INFO1_LIVE=abc; path=/; domain=.youtube.com'), 'PREF=f6=400&f7=100');
    const other = '/c02/cookie?url=' + encodeURIComponent(siteUrl + '/');
    assert.equal(await fetch(base + other, { method: 'POST', body: 'PREF=f6=400' }).then((r) => r.text()), '');
  });

  await t.test('privacy settings change over /c02/privacy', async () => {
    const res = await fetch(base + '/c02/privacy', { method: 'POST', headers: { referer: base + '/' }, body: JSON.stringify({ cookies: true, cache: true, bogus: 1 }) });
    assert.deepEqual(await res.json(), { fingerprint: true, cache: true, cookies: true });
    const cross = await get('/c02/privacy', { 'sec-fetch-site': 'cross-site', referer: base + '/' });
    assert.equal(cross.status, 403);
    await cross.text();
    const cached = await get(page, { 'sec-fetch-dest': 'document' });
    assert.match(cached.headers.get('etag'), /^W\/"c02/);
    assert.equal(cached.headers.get('cache-control'), 'max-age=600');
    await cached.text();
    const cfg = await (await get('/c02/cfg.js?fp=1&cookies=0&seed=7')).text();
    assert.ok(cfg.includes('{"fp":true,"cookies":false,"seed":7}'));
  });

  await t.test('settings only change from your own pages', async () => {
    const post = (referer) => fetch(base + '/c02/security', { method: 'POST', headers: referer ? { referer } : {}, body: '{"httpsOnly":false}' });
    for (const referer of [null, base + page, 'https://evil.test/']) {
      const res = await post(referer);
      assert.equal(res.status, 403, String(referer));
      await res.text();
    }
    assert.equal(engine.security.httpsOnly, true);
    const ok = await post(base + '/');
    assert.deepEqual(await ok.json(), { httpsOnly: false, permissions: true, cleanLinks: true, downloads: true, redirects: true, permissionSites: [] });
    engine.setSecurity({ httpsOnly: true });
  });

  await t.test('security headers on proxied pages', async () => {
    const res = await get(page, { 'sec-fetch-dest': 'document' });
    assert.equal(res.headers.get('referrer-policy'), 'same-origin');
    assert.match(res.headers.get('permissions-policy'), /camera=()/);
    assert.match(res.headers.get('permissions-policy'), /geolocation=()/);
    assert.match(await res.text(), /"security":{"perms":true,"redirects":true}/);
    engine.setSecurity({ permissionSites: ['127.0.0.1', 'bad host!'] });
    assert.deepEqual(engine.security.permissionSites, ['127.0.0.1']);
    const allowed = await get(page, { 'sec-fetch-dest': 'document' });
    assert.equal(allowed.headers.get('permissions-policy'), null, 'an allowed site gets camera and mic');
    assert.match(await allowed.text(), /"security":{"perms":false,"redirects":true}/);
    engine.setSecurity({ permissionSites: [] });
  });

  await t.test('http:// navigations go to https://, tracking parameters are removed', async () => {
    const up = await get(engine.encode('http://example.com/a?b=1'), { 'sec-fetch-dest': 'document' });
    assert.equal(up.status, 307);
    assert.equal(up.headers.get('location'), '/~/https/example.com/a?b=1');
    const clean = await get(engine.encode(siteUrl + '/next?utm_source=x&a=1&fbclid=y'), { 'sec-fetch-dest': 'document' });
    assert.equal(clean.status, 307, 'local addresses are not upgraded, but are cleaned');
    assert.equal(clean.headers.get('location'), `/~/http/127.0.0.1:${sitePort}/next?a=1`);
  });

  await t.test('meta refresh and Refresh headers to other sites are held for the runtime', async () => {
    const away = await get(engine.encode(siteUrl + '/meta-away'), { 'sec-fetch-dest': 'iframe' });
    assert.equal(away.headers.get('refresh'), null);
    const html = await away.text();
    assert.match(html, /<meta http-equiv="c02-refresh" content="0; url=\/~\/https\/ads\.example\/x">/);
    assert.match(html, /<meta http-equiv="c02-refresh" content="5; url=\/~\/https\/other\.example\/">/);
    const home = await (await get(engine.encode(siteUrl + '/meta-home'), { 'sec-fetch-dest': 'iframe' })).text();
    assert.match(home, /<meta http-equiv="refresh" content="0; url=\/~\/http\/127\.0\.0\.1:\d+\/next">/, 'same-site refresh is left alone');
  });

  await t.test('files that can run programs need a second click', async () => {
    const exe = engine.encode(siteUrl + '/setup.exe');
    const warn = await get(exe, { 'sec-fetch-dest': 'iframe' });
    assert.match(await warn.text(), /Download anyway/);
    const allow = await fetch(base + '/c02/allow', { method: 'POST', redirect: 'manual', headers: { referer: base + exe, 'content-type': 'application/x-www-form-urlencoded' }, body: 'what=download' });
    assert.equal(allow.status, 303);
    assert.equal(allow.headers.get('location'), exe);
    const file = await get(exe, { 'sec-fetch-dest': 'iframe' });
    assert.equal(await file.text(), 'MZ');
    const again = await get(exe, { 'sec-fetch-dest': 'iframe' });
    assert.match(await again.text(), /Download anyway/, 'allowed once only');
  });

  await t.test('cookies are kept server-side and sent back upstream (when allowed)', async () => {
    await get(page, { 'sec-fetch-dest': 'document' });
    const res = await get(engine.encode(siteUrl + '/echo-cookie'));
    assert.equal(await res.text(), 'sid=abc');
    const visible = await get('/c02/cookie?url=' + encodeURIComponent(siteUrl + '/'));
    assert.equal(await visible.text(), '', 'HttpOnly cookies stay hidden from page scripts');
    engine.setPrivacy({ cookies: false });
    const cleared = await get(engine.encode(siteUrl + '/echo-cookie'));
    assert.equal(await cleared.text(), '', 'turning cookies off forgets them');
  });

  await t.test('runtime files are served', async () => {
    const res = await get('/c02/sw.js');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('service-worker-allowed'), '/');
    await res.text();
  });

  await t.test('escaped root-relative requests are redirected to the right site', async () => {
    const res = await get('/style.css', { referer: base + page });
    assert.equal(res.status, 307);
    assert.equal(res.headers.get('location'), `/~/http/127.0.0.1:${sitePort}/style.css`);
  });

  await t.test('other paths are left to the app', async () => {
    const res = await get('/');
    assert.equal(await res.text(), 'app');
  });

  await t.test('cross-site requests and unknown hosts are refused', async () => {
    const cross = await get(page, { 'sec-fetch-site': 'cross-site', referer: 'https://evil.test/' });
    assert.equal(cross.status, 403);
    await cross.text();
    const rebinding = await new Promise((resolve) => {
      http.get({ host: '127.0.0.1', port, path: page, headers: { host: 'evil.test' } }, (r) => {
        r.resume();
        resolve(r.statusCode);
      });
    });
    assert.equal(rebinding, 421);
  });

  await t.test('WebSockets are bridged', async () => {
    const wsTarget = `ws://127.0.0.1:${sitePort}/`;
    const ws = new WebSocket(`ws://localhost:${port}/c02/ws?url=${encodeURIComponent(wsTarget)}`, { origin: base });
    const reply = await new Promise((resolve, reject) => {
      ws.on('open', () => ws.send('hi'));
      ws.on('message', (m) => resolve(String(m)));
      ws.on('error', reject);
    });
    ws.close();
    assert.equal(reply, 'echo:hi');
  });

  await t.test('WebSockets from other origins are refused', async () => {
    const ws = new WebSocket(`ws://localhost:${port}/c02/ws?url=${encodeURIComponent(`ws://127.0.0.1:${sitePort}/`)}`, { origin: 'https://evil.test' });
    const status = await new Promise((resolve) => {
      ws.on('unexpected-response', (req, res) => resolve(res.statusCode));
      ws.on('error', () => resolve('error'));
    });
    assert.equal(status, 403);
  });

  await t.test('private addresses are blocked by default', async () => {
    createEngine({ allowPrivate: false });
    const res = await get(page, { 'sec-fetch-dest': 'document' });
    assert.ok(res.status >= 400, `expected an error, got ${res.status}`);
    await res.text();
    createEngine({ allowPrivate: true });
  });
});

test('risky downloads are found by file name, Content-Disposition and type', () => {
  const { riskyDownload } = require('../lib/proxy');
  const check = (url, headers) => riskyDownload(new URL(url), headers);
  const bin = { 'content-type': 'application/octet-stream' };
  const cases = [
    ['https://a.test/setup.exe', bin, 'exe', 'Windows'],
    ['https://a.test/Setup.MSIX?x=1#y', bin, 'msix', 'Windows'],
    ['https://a.test/run.ps1', bin, 'ps1', 'Windows'],
    ['https://a.test/App.dmg', bin, 'dmg', 'macOS'],
    ['https://a.test/start.command', bin, 'command', 'macOS'],
    ['https://a.test/Tool-x86_64.AppImage', bin, 'appimage', 'Linux'],
    ['https://a.test/install.sh', bin, 'sh', 'Linux'],
    ['https://a.test/firmware.bin', bin, 'bin', 'Linux'],
    ['https://a.test/ext.crx', bin, 'crx', 'ChromeOS, Android or any system'],
    ['https://a.test/app.apk', bin, 'apk', 'ChromeOS, Android or any system'],
    ['https://a.test/ubuntu.iso', bin, 'iso', 'any system'],
  ];
  for (const [url, headers, ext, os] of cases) {
    const file = riskyDownload(new URL(url), headers);
    assert.equal(file && file.ext, ext, url);
    assert.equal(file.os, os, url);
  }
  // Content-Disposition names the file when the URL doesn't.
  const byHeader = check('https://a.test/download?id=123', { 'content-disposition': 'attachment; filename="Setup.AppImage"' });
  assert.equal(byHeader.name, 'Setup.AppImage');
  const utf8 = check('https://a.test/get', { 'content-disposition': `attachment; filename="x.txt"; filename*=UTF-8''%E2%9C%93%20setup.exe` });
  assert.equal(utf8.name, '✓ setup.exe', 'filename* wins');
  assert.equal(check('https://a.test/setup.exe', { ...bin, 'content-disposition': 'attachment; filename="notes.txt"' }), null, 'the saved name decides');
  // No extension at all: the MIME type decides.
  assert.equal(check('https://a.test/download/42', { 'content-type': 'application/vnd.android.package-archive' }).ext, 'apk');
  assert.equal(check('https://a.test/download/42', bin), null, 'octet-stream with no name: nothing to go on');
  // Tricks.
  const decoy = check('https://a.test/invoice.pdf.exe', bin);
  assert.equal(decoy.ext, 'exe');
  assert.equal(decoy.decoy, true);
  assert.equal(check('https://a.test/f', { 'content-disposition': 'attachment; filename="setup.exe. "' }).ext, 'exe', 'trailing dots and spaces');
  assert.equal(check('https://a.test/f', { 'content-disposition': 'attachment; filename="invoice‮fdp.exe"' }).name, 'invoicefdp.exe', 'direction marks removed');
  assert.equal(check('https://a.test/f', { 'content-disposition': 'attachment; filename="../../evil.bat"' }).name, 'evil.bat');
  // Shown, not saved.
  assert.equal(check('https://a.test/install.sh', { 'content-type': 'text/plain' }), null);
  assert.equal(check('https://a.test/app.js', { 'content-type': 'text/javascript' }), null);
  assert.equal(check('https://a.test/install.sh', { 'content-type': 'text/plain', 'content-disposition': 'attachment' }).ext, 'sh');
  assert.equal(check('https://a.test/report.pdf', { 'content-type': 'application/pdf' }), null);
  assert.equal(check('https://a.test/google.com', { 'content-type': 'text/html' }), null);
});
