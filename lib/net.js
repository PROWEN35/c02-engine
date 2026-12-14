'use strict';
// Outbound connections for the proxy. Every connection goes through safeLookup, which
// refuses private, loopback and link-local addresses so proxied pages can't reach
// this machine or the local network (set C02_ALLOW_PRIVATE=1 to allow it).

const http = require('node:http');
const https = require('node:https');
const dns = require('node:dns');
const net = require('node:net');
const zlib = require('node:zlib');

let allowPrivate = process.env.C02_ALLOW_PRIVATE === '1';

const blocked = new net.BlockList();
for (const [addr, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(addr, prefix, 'ipv4');
for (const [addr, prefix] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['100::', 64], ['2001:db8::', 32]]) {
  blocked.addSubnet(addr, prefix, 'ipv6');
}

function isBlockedAddress(address) {
  if (allowPrivate) return false;
  if (net.isIPv4(address)) return blocked.check(address, 'ipv4');
  if (net.isIPv6(address)) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (mapped) return blocked.check(mapped[1], 'ipv4');
    return blocked.check(address, 'ipv6');
  }
  return true;
}

class BlockedError extends Error {
  constructor(host) {
    super(`C02 blocks connections to private or local addresses (${host}).`);
    this.code = 'C02_BLOCKED';
  }
}

// Resolved, already-filtered addresses are cached for a minute: most pages hit the same few
// hosts many times, and Node doesn't cache DNS itself.
const dnsCache = new Map();
const DNS_TTL = 60 * 1000;

function safeLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const reply = (allowed) => {
    if (options.all) return callback(null, allowed);
    callback(null, allowed[0].address, allowed[0].family);
  };
  const cached = dnsCache.get(hostname);
  if (cached && cached.expires > Date.now()) return process.nextTick(reply, cached.allowed);
  dns.lookup(hostname, { all: true }, (err, addresses) => {
    if (err) return callback(err);
    const allowed = addresses.filter((a) => !isBlockedAddress(a.address));
    if (!allowed.length) return callback(new BlockedError(hostname));
    if (dnsCache.size > 2000) dnsCache.delete(dnsCache.keys().next().value);
    dnsCache.set(hostname, { allowed, expires: Date.now() + DNS_TTL });
    reply(allowed);
  });
}

// Throws for URLs whose host is a literal blocked IP (those skip DNS lookup).
function assertAllowedHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) && isBlockedAddress(host)) throw new BlockedError(host);
}

const agentOptions = { keepAlive: true, maxSockets: 256, maxFreeSockets: 64, lookup: safeLookup, timeout: 60000 };
const agents = { 'http:': new http.Agent(agentOptions), 'https:': new https.Agent(agentOptions) };

// One upstream HTTP request. Resolves with the IncomingMessage; never follows redirects.
function request(url, { method = 'GET', headers = {}, body = null, signal } = {}) {
  return new Promise((resolve, reject) => {
    try {
      assertAllowedHost(url.hostname);
    } catch (err) {
      return reject(err);
    }
    const mod = url.protocol === 'https:' ? https : http;
    const req = mod.request(url, { method, headers, agent: agents[url.protocol], signal });
    req.setTimeout(30000, () => req.destroy(new Error(`Timed out connecting to ${url.host}`)));
    req.once('response', resolve);
    req.once('error', reject);
    if (body && typeof body.pipe === 'function') body.pipe(req);
    else req.end(body || undefined);
  });
}

// Decompresses a response stream according to its Content-Encoding.
function decoded(stream, encoding) {
  const enc = String(encoding || '').trim().toLowerCase();
  let d = null;
  if (enc === 'gzip' || enc === 'x-gzip') d = zlib.createGunzip();
  else if (enc === 'deflate') d = zlib.createInflate();
  else if (enc === 'br') d = zlib.createBrotliDecompress();
  else if (enc === 'zstd' && zlib.createZstdDecompress) d = zlib.createZstdDecompress();
  if (!d) return stream;
  stream.on('error', (err) => d.destroy(err));
  return stream.pipe(d);
}

function readAll(stream, limit = 64 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    stream.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        stream.destroy();
        reject(new Error('Response too large to rewrite'));
      } else chunks.push(c);
    });
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

// Lets targets on this machine or the local network through (off by default).
function setAllowPrivate(value) {
  allowPrivate = Boolean(value);
  dnsCache.clear();
}

module.exports = { setAllowPrivate, request, decoded, readAll, safeLookup, assertAllowedHost, isBlockedAddress, BlockedError };
