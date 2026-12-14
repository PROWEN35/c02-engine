'use strict';
// WebSocket bridge: the page opens ws://<proxy>/c02/ws?url=<real ws url>; the server opens the
// real connection (with that site's cookies and Origin) and relays frames both ways.

const { WebSocket, WebSocketServer } = require('ws');
const { safeLookup, assertAllowedHost } = require('./net');

function attachWebSockets(server, jar, allow = () => true) {
  const wss = new WebSocketServer({
    noServer: true,
    perMessageDeflate: false,
    handleProtocols: (protocols, req) => req.c02Protocol || false,
  });

  server.on('upgrade', (req, socket, head) => {
    const reject = (code, text) => {
      socket.end(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    };
    let target;
    let origin;
    let params;
    try {
      params = new URL(req.url, 'http://x');
    } catch {
      return reject(400, 'Bad Request');
    }
    // Other upgrade paths belong to the host app: leave them alone.
    if (params.pathname !== '/c02/ws') return;
    if (!allow(req)) return reject(403, 'Forbidden');
    try {
      target = new URL(params.searchParams.get('url'));
      if (target.protocol !== 'ws:' && target.protocol !== 'wss:') throw new Error('bad scheme');
      origin = params.searchParams.get('origin') || `${target.protocol === 'wss:' ? 'https' : 'http'}://${target.host}`;
      assertAllowedHost(target.hostname);
    } catch {
      return reject(400, 'Bad Request');
    }

    const httpUrl = new URL(target.href);
    httpUrl.protocol = target.protocol === 'wss:' ? 'https:' : 'http:';
    const protocols = String(req.headers['sec-websocket-protocol'] || '')
      .split(',')
      .map((p) => p.trim())
      .filter(Boolean);
    const headers = { origin, 'user-agent': req.headers['user-agent'] || '' };
    if (req.headers['accept-language']) headers['accept-language'] = req.headers['accept-language'];
    let pageSite = null;
    try {
      pageSite = new URL(origin);
    } catch {}
    const cookie = jar.header(httpUrl, { site: pageSite });
    if (cookie) headers.cookie = cookie;

    const upstream = new WebSocket(target.href, protocols, {
      headers,
      lookup: safeLookup,
      handshakeTimeout: 15000,
      perMessageDeflate: true,
      followRedirects: false,
    });
    upstream.on('upgrade', (res) => {
      if (res.headers['set-cookie']) jar.setFromHeaders(httpUrl, res.headers['set-cookie']);
    });
    upstream.once('unexpected-response', (r, res) => {
      reject(502, 'Bad Gateway');
      res.resume();
    });
    upstream.once('error', () => {
      if (socket.writable && !socket.destroyed && !req.c02Upgraded) reject(502, 'Bad Gateway');
    });
    upstream.once('open', () => {
      req.c02Protocol = upstream.protocol || false;
      req.c02Upgraded = true;
      wss.handleUpgrade(req, socket, head, (client) => relay(client, upstream));
    });
    socket.on('error', () => upstream.terminate());
    socket.on('close', () => {
      if (!req.c02Upgraded) upstream.terminate();
    });
  });
}

const safeCode = (code) => (code >= 1000 && code < 5000 && code !== 1004 && code !== 1005 && code !== 1006 && code !== 1015 ? code : 1000);

function relay(client, upstream) {
  client.on('message', (data, isBinary) => {
    if (upstream.readyState === WebSocket.OPEN) upstream.send(data, { binary: isBinary });
  });
  upstream.on('message', (data, isBinary) => {
    if (client.readyState === WebSocket.OPEN) client.send(data, { binary: isBinary });
  });
  client.on('close', (code, reason) => {
    if (upstream.readyState <= WebSocket.OPEN) upstream.close(safeCode(code), reason);
  });
  upstream.on('close', (code, reason) => {
    if (client.readyState <= WebSocket.OPEN) client.close(safeCode(code), reason);
  });
  client.on('error', () => upstream.terminate());
  upstream.on('error', () => client.terminate());
}

module.exports = { attachWebSockets };
