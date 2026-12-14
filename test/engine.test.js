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
      res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'sid=abc; Path=/; HttpOnly', 'x-frame-options': 'DENY' });
      return res.end('<html><head><title>t</title></head><body><a href="/next">n</a><script>window.x = location.pathname</script></body></html>');
    }
    if (req.url === '/style.css') {
      res.writeHead(200, { 'content-type': 'text/css' });
      return res.end('body{background:url(/bg.png)}');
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

  await t.test('cookies are kept server-side and sent back upstream', async () => {
    const res = await get(engine.encode(siteUrl + '/echo-cookie'));
    assert.equal(await res.text(), 'sid=abc');
    const visible = await get('/c02/cookie?url=' + encodeURIComponent(siteUrl + '/'));
    assert.equal(await visible.text(), '', 'HttpOnly cookies stay hidden from page scripts');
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
