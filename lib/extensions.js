'use strict';
// Extensions: your own userscripts (JavaScript) and userstyles (CSS), injected into proxied
// pages whose address matches. Not Chrome extensions (.crx): those need the browser itself.
//
// Userscript headers are understood (// ==UserScript== with @name, @match, @include,
// @exclude, @run-at, @noframes), so many simple scripts from userscript sites work. Of the
// GM_* APIs only GM_addStyle exists. Matching uses globs only, never regular expressions, so
// no pattern can make the server hang.

const fs = require('node:fs');
const path = require('node:path');
const C = require('../client/rewrite.js');

const LIMITS = { count: 50, code: 512 * 1024, total: 4 * 1024 * 1024, patterns: 50, pattern: 500 };
const RUN_AT = new Set(['document-start', 'document-end', 'document-idle']);
const SOURCES = new Set(['store', 'user', 'url']);

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : '');

// ---------------------------------------------------------------- userscript header

function parseHeader(code) {
  const out = { match: [], include: [], exclude: [] };
  const block = /\/\/\s*==UserScript==([\s\S]*?)\/\/\s*==\/UserScript==/.exec(code || '');
  if (!block) return null;
  for (const line of block[1].split('\n')) {
    const m = /^\s*\/\/\s*@([\w:-]+)(?:\s+(.*?))?\s*$/.exec(line);
    if (!m) continue;
    const [, key, value = ''] = m;
    if (key === 'match' || key === 'include') out[key].push(value);
    else if (key === 'exclude' || key === 'exclude-match') out.exclude.push(value);
    else if (key === 'noframes') out.noframes = true;
    else if (key === 'run-at') out.runAt = value;
    else if (['name', 'description', 'version', 'author'].includes(key) && !(key in out)) out[key] = value;
  }
  return out;
}

// ---------------------------------------------------------------- matching

// Wildcard match where * is any run of characters. Linear-time greedy matching, no regex.
function wildcard(pattern, str) {
  let p = 0;
  let s = 0;
  let star = -1;
  let mark = 0;
  while (s < str.length) {
    if (p < pattern.length && pattern[p] !== '*' && pattern[p] === str[s]) {
      p++;
      s++;
    } else if (p < pattern.length && pattern[p] === '*') {
      star = p++;
      mark = s;
    } else if (star >= 0) {
      p = star + 1;
      s = ++mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') p++;
  return p === pattern.length;
}

// One @match / @include pattern against a real URL (never the /~/ proxy path).
//   *://*.example.com/*   match pattern: scheme, host (with *. for subdomains), path glob
//   https://example.com*  glob: compared with the whole address
//   *  or  <all_urls>     every http(s) page
function matchesPattern(pattern, url) {
  const p = pattern.trim().toLowerCase();
  if (!p || p.startsWith('/')) return false; // regex @include is not supported
  if (p === '*' || p === '<all_urls>' || p === '*://*/*') return url.protocol === 'http:' || url.protocol === 'https:';
  const href = url.href.toLowerCase().replace(/#.*$/, '');
  const m = /^(\*|https?):\/\/([^/]*)(\/.*)?$/.exec(p);
  if (m && !m[2].includes('*', m[2].startsWith('*.') ? 2 : 0)) {
    const [, scheme, host, pathGlob = '/*'] = m;
    if (scheme !== '*' && scheme !== url.protocol.slice(0, -1)) return false;
    if (scheme === '*' && url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    const hostname = url.hostname.toLowerCase();
    const hostOk =
      host === '*' ||
      (host.startsWith('*.') ? hostname === host.slice(2) || hostname.endsWith(host.slice(1)) : hostname === host.replace(/:\d+$/, ''));
    return hostOk && wildcard(pathGlob, (url.pathname + url.search).toLowerCase());
  }
  return wildcard(p, href);
}

function matches(ext, url) {
  const include = ext.match.length ? ext.match : ['*'];
  return include.some((p) => matchesPattern(p, url)) && !ext.exclude.some((p) => matchesPattern(p, url));
}

// ---------------------------------------------------------------- validation

const patterns = (list) =>
  (Array.isArray(list) ? list : [])
    .filter((p) => typeof p === 'string' && p.trim())
    .slice(0, LIMITS.patterns)
    .map((p) => p.trim().slice(0, LIMITS.pattern));

// A clean extension from untrusted input, or null. The userscript header fills in what the
// input leaves out.
function normalize(input, index) {
  if (!input || typeof input !== 'object') return null;
  const js = text(input.js, LIMITS.code);
  const css = text(input.css, LIMITS.code);
  if (!js && !css) return null;
  const header = parseHeader(js) || {};
  const match = patterns(input.match).length ? patterns(input.match) : patterns([...(header.match || []), ...(header.include || [])]);
  const runAt = RUN_AT.has(input.runAt) ? input.runAt : RUN_AT.has(header.runAt) ? header.runAt : 'document-end';
  const id = /^[a-z0-9-]{1,64}$/.test(input.id) ? input.id : `ext-${index}-${Date.now().toString(36)}`;
  return {
    id,
    name: text(input.name, 100) || text(header.name, 100) || 'Untitled extension',
    description: text(input.description, 300) || text(header.description, 300),
    version: text(input.version, 30) || text(header.version, 30),
    author: text(input.author, 100) || text(header.author, 100),
    source: SOURCES.has(input.source) ? input.source : 'user',
    url: text(input.url, 2000),
    match,
    exclude: patterns(input.exclude).length ? patterns(input.exclude) : patterns(header.exclude),
    runAt,
    noframes: typeof input.noframes === 'boolean' ? input.noframes : Boolean(header.noframes),
    enabled: input.enabled !== false,
    js,
    css,
  };
}

// ---------------------------------------------------------------- page markup

// Each extension runs in its own function, after the C02 runtime, with errors kept to itself.
// The code goes through the rewriter, so it sees the real site's location like page scripts.
function scriptFor(ext) {
  let code;
  try {
    code = C.rewriteJS(ext.js);
  } catch {
    code = ext.js;
  }
  const info = JSON.stringify({ id: ext.id, name: ext.name, version: ext.version });
  const run =
    ext.runAt === 'document-start'
      ? 'run();'
      : ext.runAt === 'document-end'
        ? "if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run,{once:true});else run();"
        : "if(document.readyState==='complete')setTimeout(run);else addEventListener('load',function(){setTimeout(run)},{once:true});";
  const frames = ext.noframes ? 'try{if(window.parent!==window&&window.parent.__c02)return}catch(e){return}' : '';
  return (
    `(function(){${frames}var GM_info={script:${info},scriptHandler:'C02'};` +
    `var GM_addStyle=function(css){var s=document.createElement('style');s.textContent=css;(document.head||document.documentElement).appendChild(s);return s};` +
    `var run=function(){try{(function(unsafeWindow){\n${code}\n}).call(window,window)}catch(e){console.error('[C02 extension] '+GM_info.script.name,e)}};${run}})();`
  );
}

const escapeEnd = (code, tag) => {
  let out = code.replace(new RegExp(`</(${tag})`, 'gi'), '<\\/$1');
  if (tag === 'script' && /<script/i.test(out)) out = out.replace(/<!--/g, '<\\!--');
  return out;
};

function markupFor(ext) {
  let out = '';
  if (ext.css) out += `<style data-c02-ext="${ext.id}">${escapeEnd(ext.css, 'style')}</style>`;
  if (ext.js) out += `<script data-c02-ext="${ext.id}">${escapeEnd(scriptFor(ext), 'script')}</script>`;
  return out;
}

// ---------------------------------------------------------------- the set

class Extensions {
  // options.file: where the list is kept between runs (JSON). Without it, memory only.
  constructor(options = {}) {
    this.file = options.file || null;
    this.list = [];
    this.markup = new Map(); // id -> injected markup, built once per change
    if (this.file) {
      try {
        this.set(JSON.parse(fs.readFileSync(this.file, 'utf8')), { save: false });
      } catch {}
    }
  }

  // Replaces the whole list. Returns the list as stored (cleaned, with limits applied).
  set(input, { save = true } = {}) {
    const out = [];
    let total = 0;
    const ids = new Set();
    for (const [i, item] of (Array.isArray(input) ? input : []).entries()) {
      const ext = normalize(item, i);
      if (!ext || ids.has(ext.id)) continue;
      total += ext.js.length + ext.css.length;
      if (out.length >= LIMITS.count || total > LIMITS.total) break;
      ids.add(ext.id);
      out.push(ext);
    }
    this.list = out;
    this.markup = new Map(out.map((ext) => [ext.id, markupFor(ext)]));
    if (save && this.file) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(out, null, 1));
      fs.renameSync(tmp, this.file);
    }
    return this.list;
  }

  // Markup to inject into an HTML page at `url` (a real URL).
  for(url) {
    let out = '';
    for (const ext of this.list) if (ext.enabled && matches(ext, url)) out += this.markup.get(ext.id);
    return out;
  }
}

module.exports = { Extensions, parseHeader, matchesPattern, LIMITS };
