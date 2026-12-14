/*
 * C02 rewriter: the URL scheme plus HTML, CSS and JavaScript rewriting.
 * Shared by the Node server, the service worker, proxied pages and workers.
 *
 * URL scheme: https://site.com/a/b?q=1  ->  /~/https/site.com/a/b?q=1
 * Relative URLs inside a proxied page resolve naturally against that path.
 * Worker scripts use /~w/ (classic) or /~mw/ (module) so the server knows to add the runtime.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.C02 = api;
})(typeof self !== 'undefined' ? self : globalThis, function () {
  'use strict';

  const api = { version: '1', origin: '' };

  // ---------------------------------------------------------------- URL scheme

  const PATH_RE = /^\/~(w|mw)?\/(https?)\/([^/?#]+)(.*)$/;

  function encode(url, kind) {
    const u = url instanceof URL ? url : new URL(url);
    return `/~${kind || ''}/${u.protocol.slice(0, -1)}/${u.host}${u.pathname}${u.search}${u.hash}`;
  }

  // "/~/https/site.com/a?b" -> { url: "https://site.com/a?b", kind: "" }
  function decodePath(path) {
    const m = PATH_RE.exec(path);
    if (!m) return null;
    const rest = m[4] || '/';
    return { url: `${m[2]}://${m[3]}${rest.startsWith('/') ? rest : '/' + rest}`, kind: m[1] || '' };
  }

  // Absolute URL on our origin (or a bare path) -> target URL string, or null.
  function decodeURL(value) {
    if (typeof value !== 'string' || !value) return null;
    if (value.startsWith('/~')) {
      const d = decodePath(value);
      return d && d.url;
    }
    let u;
    try {
      u = new URL(value);
    } catch {
      return null;
    }
    if (api.origin && u.origin !== api.origin) return null;
    const d = decodePath(u.pathname + u.search + u.hash);
    return d && d.url;
  }

  const SKIP_URL = /^(?:#|data:|blob:|about:|mailto:|tel:|sms:|intent:|chrome|edge|file:|ws:|wss:|view-source:)/i;

  // Rewrite one URL found in a page so it goes through the proxy.
  function rewriteUrl(raw, base, kind) {
    const value = String(raw).trim();
    if (!value) return raw;
    if (/^javascript:/i.test(value)) return 'javascript:' + rewriteJS(value.slice(11));
    if (SKIP_URL.test(value) || value.startsWith('/~') || value.startsWith('/c02/')) return raw;
    let abs;
    try {
      abs = new URL(value, base);
    } catch {
      return raw;
    }
    if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return raw;
    if (api.origin && abs.origin === api.origin) {
      // Already a proxy URL, or a proxy-origin path that escaped: map it onto the site.
      if (abs.pathname.startsWith('/~') || abs.pathname.startsWith('/c02/')) return abs.pathname + abs.search + abs.hash;
      try {
        const site = new URL(base);
        if (site.origin !== api.origin) return encode(new URL(abs.pathname + abs.search + abs.hash, site.origin), kind);
      } catch {}
      return raw;
    }
    return encode(abs, kind);
  }

  function rewriteSrcset(value, base) {
    const out = [];
    const s = String(value);
    let i = 0;
    while (i < s.length) {
      while (i < s.length && /[\s,]/.test(s[i])) i++;
      if (i >= s.length) break;
      let j = i;
      while (j < s.length && !/\s/.test(s[j])) j++;
      let url = s.slice(i, j);
      let trailingComma = false;
      if (url.endsWith(',') && !url.startsWith('data:')) {
        url = url.replace(/,+$/, '');
        trailingComma = true;
      }
      i = j;
      let desc = '';
      if (!trailingComma) {
        let k = i;
        while (k < s.length && s[k] !== ',') k++;
        desc = s.slice(i, k).trim();
        i = k;
      }
      out.push(rewriteUrl(url, base) + (desc ? ' ' + desc : ''));
    }
    return out.join(', ');
  }

  // ---------------------------------------------------------------- CSS

  function rewriteCSS(css, base) {
    return String(css)
      .replace(/url\(\s*(['"]?)(.*?)\1\s*\)/gi, (match, quote, url) => {
        if (!url.trim()) return match;
        const next = rewriteUrl(url, base);
        if (next === url) return match;
        return `url("${String(next).replace(/["\\\n]/g, encodeURIComponent)}")`;
      })
      .replace(/@import\s+(['"])(.*?)\1/gi, (match, quote, url) => `@import ${quote}${rewriteUrl(url, base)}${quote}`);
  }

  // ---------------------------------------------------------------- HTML

  const ENTITY = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
  const decodeEntities = (s) =>
    s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);?/gi, (m, e) => {
      const k = e.toLowerCase();
      if (k[0] === '#') {
        const code = k[1] === 'x' ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10);
        return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
      }
      return ENTITY[k] ?? m;
    });
  const escapeAttr = (s) => String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;');

  const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'poster', 'background', 'longdesc', 'xlink:href', 'lowsrc', 'dynsrc']);
  const DROP_ATTRS = new Set(['integrity', 'ping', 'manifest', 'nonce']);
  const JS_TYPES = /^(?:|module|(?:text|application)\/(?:x-)?(?:java|ecma)script|text\/jsx|text\/babel)$/i;
  const RAW_TAGS = 'script|style|textarea|title|xmp|noscript|noembed|noframes|iframe';
  const TOKEN_RE = new RegExp(
    '<!--[\\s\\S]*?(?:--!?>|$)' +
      `|<(${RAW_TAGS})\\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\\s\\S]*?)(<\\/\\1\\s*>|$)` +
      "|<([a-zA-Z][^\\s/>]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>",
    'gi'
  );
  const ATTR_RE = /([^\s"'>\/=]+)(?:(\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

  function attrValue(attrs, name) {
    const re = new RegExp(ATTR_RE.source, 'g');
    let m;
    while ((m = re.exec(attrs))) {
      if (m[1].toLowerCase() === name) return m[3] ?? m[4] ?? m[5] ?? '';
    }
    return null;
  }

  function rewriteImportMap(json, base) {
    try {
      const map = JSON.parse(json);
      const fix = (obj) => {
        if (!obj || typeof obj !== 'object') return obj;
        const out = {};
        for (const [k, v] of Object.entries(obj)) {
          const key = /^(?:https?:)?\/\//.test(k) || k.startsWith('/') ? rewriteUrl(k, base) : k;
          out[key] = typeof v === 'string' ? rewriteUrl(v, base) : v;
        }
        return out;
      };
      if (map.imports) map.imports = fix(map.imports);
      if (map.scopes) {
        const scopes = {};
        for (const [k, v] of Object.entries(map.scopes)) scopes[rewriteUrl(k, base)] = fix(v);
        map.scopes = scopes;
      }
      return JSON.stringify(map);
    } catch {
      return json;
    }
  }

  // Rewrites an HTML document or fragment. opts.inject: markup placed first in <head>.
  function rewriteHTML(html, base, opts = {}) {
    let baseUrl = base;
    let injected = !opts.inject;
    const out = [];
    let last = 0;
    let htmlTagEnd = -1;
    const src = String(html);

    const processAttrs = (tag, attrs) => {
      let dropTag = false;
      const t = tag.toLowerCase();
      if (t === 'meta') {
        const equiv = (attrValue(attrs, 'http-equiv') || '').toLowerCase();
        const name = (attrValue(attrs, 'name') || '').toLowerCase();
        if (equiv === 'content-security-policy' || equiv === 'content-security-policy-report-only' || name === 'referrer') dropTag = true;
        if (equiv === 'refresh') {
          attrs = attrs.replace(ATTR_RE, (m, n, eq, dq, sq, uq) => {
            if (n.toLowerCase() !== 'content' || !eq) return m;
            const v = decodeEntities(dq ?? sq ?? uq ?? '');
            const fixed = v.replace(/(;\s*url\s*=\s*)(['"]?)([^'"]+)\2/i, (mm, pre, q, u) => pre + q + rewriteUrl(u, baseUrl) + q);
            return `${n}="${escapeAttr(fixed)}"`;
          });
          return { attrs, dropTag };
        }
      }
      if (t === 'base') {
        const href = attrValue(attrs, 'href');
        if (href !== null) {
          try {
            baseUrl = new URL(decodeEntities(href), baseUrl).href;
          } catch {}
        }
      }
      attrs = attrs.replace(ATTR_RE, (m, name, eq, dq, sq, uq) => {
        const n = name.toLowerCase();
        if (DROP_ATTRS.has(n)) return '';
        if (!eq) return m;
        const raw = dq ?? sq ?? uq ?? '';
        const value = decodeEntities(raw);
        let next = null;
        if (URL_ATTRS.has(n) || (n === 'data' && t === 'object')) next = rewriteUrl(value, baseUrl);
        else if (n === 'srcset' || n === 'imagesrcset') next = rewriteSrcset(value, baseUrl);
        else if (n === 'style') next = rewriteCSS(value, baseUrl);
        else if (n.length > 2 && n.startsWith('on')) next = rewriteJS(value);
        else if (n === 'srcdoc') next = rewriteHTML(value, baseUrl, { inject: opts.srcdocInject ? opts.srcdocInject(baseUrl) : '' , srcdocInject: opts.srcdocInject });
        if (next === null || next === value) return m;
        return `${name}="${escapeAttr(next)}"`;
      });
      return { attrs, dropTag };
    };

    const flush = (to) => {
      out.push(src.slice(last, to));
      last = to;
    };
    const injectNow = () => {
      if (!injected) {
        out.push(opts.inject);
        injected = true;
      }
    };

    const tokens = new RegExp(TOKEN_RE.source, 'gi');
    let m;
    while ((m = tokens.exec(src))) {
      const start = m.index;
      const end = start + m[0].length;
      if (m[0].startsWith('<!--')) continue;
      if (m[1]) {
        // raw-text element: <script>, <style>, <textarea>, ...
        const tag = m[1];
        const t = tag.toLowerCase();
        if (!injected && (t === 'script' || t === 'style')) {
          flush(start);
          injectNow();
        }
        const { attrs, dropTag } = processAttrs(tag, m[2]);
        let body = m[3];
        if (t === 'script' && attrValue(m[2], 'src') === null) {
          const type = (decodeEntities(attrValue(m[2], 'type') || '')).trim();
          if (JS_TYPES.test(type)) body = rewriteJS(body);
          else if (type.toLowerCase() === 'importmap') body = rewriteImportMap(body, baseUrl);
        } else if (t === 'style') {
          body = rewriteCSS(body, baseUrl);
        }
        flush(start);
        if (!dropTag) out.push(`<${tag}${attrs}>${body}${m[4]}`);
        last = end;
        continue;
      }
      const tag = m[5];
      const t = tag.toLowerCase();
      if (t === 'html') {
        flush(start);
        out.push(`<${tag}${processAttrs(tag, m[6]).attrs}>`);
        last = end;
        htmlTagEnd = out.length;
        continue;
      }
      if (t === 'head') {
        flush(start);
        const { attrs } = processAttrs(tag, m[6]);
        out.push(`<${tag}${attrs}>`);
        last = end;
        injectNow();
        continue;
      }
      if (!injected && t !== 'meta' && t !== 'title' && t !== 'link' && t !== 'base' && t !== '!doctype') {
        flush(start);
        injectNow();
      }
      const { attrs, dropTag } = processAttrs(tag, m[6]);
      if (attrs === m[6] && !dropTag) continue;
      flush(start);
      if (!dropTag) out.push(`<${tag}${attrs}>`);
      last = end;
    }
    flush(src.length);
    if (!injected) {
      if (htmlTagEnd >= 0) out.splice(htmlTagEnd, 0, opts.inject);
      else out.unshift(opts.inject);
    }
    return out.join('');
  }

  // ---------------------------------------------------------------- JavaScript
  //
  // A single-pass tokenizer, not a parser. It renames the identifiers `location`, `top` and
  // `parent` to `__c02$location` etc., which the runtime defines as accessors that return
  // the proxied site's values. Member access (`x.top`) becomes `x.__c02$top`, handled by an
  // Object.prototype accessor that falls back to the real property for ordinary objects.
  // Object-literal keys, methods and class members keep their names; shorthand `{top}`
  // becomes `{top: __c02$top}`. `eval(code)` becomes `eval(__c02$e(code))` so evaluated
  // strings are rewritten too while staying a direct eval.

  const NAMES = new Set(['location', 'top', 'parent']);
  const V = '__c02$';
  const REGEX_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await', 'extends']);
  const OBJECT_AFTER_WORD = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'yield', 'await', 'extends', 'var', 'let', 'const']);
  const MEMBER_MODIFIERS = new Set(['get', 'set', 'static', 'async', 'accessor']);
  const SPEC_ENDERS = new Set(['default', 'function', 'class', 'const', 'let', 'var', 'async', 'from']);
  const HAS_TARGET = /location|top|parent|eval/;

  const isSpace = (c) => c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 0xa0 || c === 0xfeff || c === 0x2028 || c === 0x2029;
  const isIdStart = (c) => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || c === 36 || c === 95 || c > 127 || c === 92;
  const isIdPart = (c) => isIdStart(c) || (c >= 48 && c <= 57);

  function rewriteJS(input) {
    const src = String(input);
    if (!HAS_TARGET.test(src)) return src;
    const len = src.length;
    const out = [];
    let last = 0;
    let prevType = ''; // '' start, p punct, i word, m member name, s string, n number, r regex
    let prevVal = '';
    // Nesting stack: b block, o object/pattern, c class body, t template expression,
    // s import/export specifiers, p parentheses, a square brackets.
    const braces = [];
    const parens = [];
    let classDepth = -1;
    let pendingSpec = false;
    let lastClosed = 'b';
    let evalNext = false;

    const flush = (to) => {
      out.push(src.slice(last, to));
      last = to;
    };
    const replace = (from, to, text) => {
      flush(from);
      out.push(text);
      last = to;
    };
    const peek = (j) => {
      while (j < len) {
        const c = src.charCodeAt(j);
        if (isSpace(c)) {
          j++;
          continue;
        }
        if (c === 47) {
          const n = src.charCodeAt(j + 1);
          if (n === 47) {
            j = src.indexOf('\n', j);
            if (j < 0) return len;
            continue;
          }
          if (n === 42) {
            j = src.indexOf('*/', j + 2);
            if (j < 0) return len;
            j += 2;
            continue;
          }
        }
        return j;
      }
      return len;
    };
    const regexAllowed = () => {
      if (!prevType) return true;
      if (prevType === 'p') {
        if (prevVal === ')' || prevVal === ']' || prevVal === '++' || prevVal === '--') return false;
        if (prevVal === '}') return lastClosed === 'b' || lastClosed === 'c';
        return true;
      }
      if (prevType === 'i') return REGEX_AFTER_WORD.has(prevVal);
      return false;
    };
    const DECLARE = new Set(['var', 'let', 'const']);
    const inPattern = () => {
      const top = braces[braces.length - 1];
      return (top === 'P' || top === 'A') && !(prevType === 'p' && prevVal === '=');
    };
    const braceType = () => {
      if (prevType === 'i' && DECLARE.has(prevVal)) return 'P';
      if (inPattern()) return 'P';
      if (!prevType) return 'b';
      if (prevType === 'p') return prevVal === ')' || prevVal === ';' || prevVal === '{' || prevVal === '}' || prevVal === '=>' ? 'b' : 'o';
      if (prevType === 'i') return OBJECT_AFTER_WORD.has(prevVal) ? 'o' : 'b';
      return 'b';
    };
    // Scans template text from j; returns [index after it, true if it stopped at "${"].
    const scanTemplate = (j) => {
      while (j < len) {
        const c = src.charCodeAt(j);
        if (c === 92) {
          j += 2;
          continue;
        }
        if (c === 96) return [j + 1, false];
        if (c === 36 && src.charCodeAt(j + 1) === 123) return [j + 2, true];
        j++;
      }
      return [len, false];
    };

    const word = (w, start, end) => {
      if (w.charCodeAt(0) === 35) {
        prevType = 'm';
        prevVal = w;
        return;
      }
      const member = prevType === 'p' && (prevVal === '.' || prevVal === '?.');
      const ctx = braces.length ? braces[braces.length - 1] : 'b';
      const itemStart = prevType === 'p' && (prevVal === '{' || prevVal === ',');
      const modifier = (prevType === 'i' && MEMBER_MODIFIERS.has(prevVal)) || (prevType === 'p' && prevVal === '*');
      const classMember = ctx === 'c' && (!prevType || (prevType === 'p' && (prevVal === '{' || prevVal === ';' || prevVal === '}')) || modifier);
      const objectKey = ctx === 'o' && (itemStart || modifier);
      if (!member) {
        if (pendingSpec && SPEC_ENDERS.has(w)) pendingSpec = false;
        if (w === 'class') {
          classDepth = braces.length;
        } else if (w === 'import' || w === 'export') {
          const n = src.charCodeAt(peek(end));
          if (n !== 40 && n !== 46) pendingSpec = true;
        } else if (w === 'eval' && !classMember && !objectKey) {
          if (src.charCodeAt(peek(end)) === 40) evalNext = true;
        }
      }
      if (NAMES.has(w)) {
        if (member) {
          replace(start, end, V + w);
        } else if (prevType === 'i' && (prevVal === 'break' || prevVal === 'continue')) {
          // label reference: keep
        } else {
          const ni = peek(end);
          const n = src.charCodeAt(ni);
          if (ctx === 'P') {
            replace(start, end, V + w);
          } else if (ctx === 'o') {
            if ((itemStart || modifier) && (n === 58 || n === 40)) {
              // object key or method name: keep
            } else if (itemStart && (n === 44 || n === 125 || n === 61)) {
              replace(start, end, `${w}: ${V}${w}`);
            } else {
              replace(start, end, V + w);
            }
          } else if (ctx === 'c') {
            if (!classMember) replace(start, end, V + w);
          } else {
            const stmtStart = !prevType || (prevType === 'p' && (prevVal === ';' || prevVal === '{' || prevVal === '}'));
            const label = n === 58 && src.charCodeAt(ni + 1) !== 58 && stmtStart && ctx !== 's';
            if (!label) replace(start, end, V + w);
          }
        }
      }
      prevType = member ? 'm' : 'i';
      prevVal = w;
    };

    let i = 0;
    while (i < len) {
      const c = src.charCodeAt(i);
      if (isSpace(c)) {
        i++;
        continue;
      }
      if (c === 47) {
        const n = src.charCodeAt(i + 1);
        if (n === 47) {
          const e = src.indexOf('\n', i);
          i = e < 0 ? len : e;
          continue;
        }
        if (n === 42) {
          const e = src.indexOf('*/', i + 2);
          i = e < 0 ? len : e + 2;
          continue;
        }
        if (regexAllowed()) {
          let j = i + 1;
          let inClass = false;
          let ok = false;
          while (j < len) {
            const d = src.charCodeAt(j);
            if (d === 10 || d === 13) break;
            if (d === 92) {
              j += 2;
              continue;
            }
            if (inClass) {
              if (d === 93) inClass = false;
            } else if (d === 91) inClass = true;
            else if (d === 47) {
              ok = true;
              j++;
              break;
            }
            j++;
          }
          if (ok) {
            while (j < len && isIdPart(src.charCodeAt(j))) j++;
            i = j;
            prevType = 'r';
            prevVal = '';
            continue;
          }
        }
        i += n === 61 ? 2 : 1;
        prevType = 'p';
        prevVal = '/';
        continue;
      }
      if (c === 34 || c === 39) {
        let j = i + 1;
        while (j < len) {
          const d = src.charCodeAt(j);
          if (d === 92) {
            j += 2;
            continue;
          }
          if (d === c) {
            j++;
            break;
          }
          if (d === 10) break;
          j++;
        }
        i = j;
        prevType = 's';
        prevVal = '';
        pendingSpec = false;
        continue;
      }
      if (c === 96) {
        const [j, expr] = scanTemplate(i + 1);
        i = j;
        if (expr) {
          braces.push('t');
          prevType = 'p';
          prevVal = '${';
        } else {
          prevType = 's';
          prevVal = '';
        }
        continue;
      }
      if (isIdStart(c) || c === 35) {
        let j = i + 1;
        while (j < len && isIdPart(src.charCodeAt(j))) j++;
        word(src.slice(i, j), i, j);
        i = j;
        continue;
      }
      if ((c >= 48 && c <= 57) || (c === 46 && src.charCodeAt(i + 1) >= 48 && src.charCodeAt(i + 1) <= 57)) {
        let j = i + 1;
        const hex = c === 48 && (src.charCodeAt(i + 1) | 32) === 120;
        while (j < len) {
          const d = src.charCodeAt(j);
          if (isIdPart(d) || d === 46) {
            j++;
            continue;
          }
          if ((d === 43 || d === 45) && !hex && (src.charCodeAt(j - 1) | 32) === 101) {
            j++;
            continue;
          }
          break;
        }
        i = j;
        prevType = 'n';
        prevVal = '';
        continue;
      }
      switch (c) {
        case 123: {
          let t;
          if (classDepth === braces.length) {
            t = 'c';
            classDepth = -1;
          } else if (pendingSpec) {
            t = 's';
            pendingSpec = false;
          } else t = braceType();
          braces.push(t);
          i++;
          prevType = 'p';
          prevVal = '{';
          continue;
        }
        case 125: {
          let t = braces.pop();
          while (t === 'p' || t === 'a' || t === 'A') t = braces.pop();
          if (t === 't') {
            const [j, expr] = scanTemplate(i + 1);
            i = j;
            if (expr) {
              braces.push('t');
              prevType = 'p';
              prevVal = '${';
            } else {
              prevType = 's';
              prevVal = '';
            }
            continue;
          }
          lastClosed = t || 'b';
          i++;
          prevType = 'p';
          prevVal = '}';
          continue;
        }
        case 40:
          braces.push('p');
          parens.push(evalNext);
          if (evalNext) {
            flush(i + 1);
            out.push(V + 'e(');
            evalNext = false;
          }
          i++;
          prevType = 'p';
          prevVal = '(';
          continue;
        case 41:
          while (braces.length && (braces[braces.length - 1] === 'a' || braces[braces.length - 1] === 'A')) braces.pop();
          if (braces[braces.length - 1] === 'p') braces.pop();
          if (parens.pop()) {
            flush(i);
            out.push(')');
          }
          i++;
          prevType = 'p';
          prevVal = ')';
          continue;
        case 46:
          if (src.charCodeAt(i + 1) === 46 && src.charCodeAt(i + 2) === 46) {
            i += 3;
            prevType = 'p';
            prevVal = '...';
            continue;
          }
          i++;
          prevType = 'p';
          prevVal = '.';
          continue;
        case 63: {
          const n = src.charCodeAt(i + 1);
          if (n === 46 && !(src.charCodeAt(i + 2) >= 48 && src.charCodeAt(i + 2) <= 57)) {
            i += 2;
            prevVal = '?.';
          } else if (n === 63) {
            i += src.charCodeAt(i + 2) === 61 ? 3 : 2;
            prevVal = '??';
          } else {
            i++;
            prevVal = '?';
          }
          prevType = 'p';
          continue;
        }
        case 61:
          if (src.charCodeAt(i + 1) === 62) {
            i += 2;
            prevVal = '=>';
          } else {
            i++;
            prevVal = '=';
          }
          prevType = 'p';
          continue;
        case 43:
        case 45: {
          const n = src.charCodeAt(i + 1);
          if (n === c) {
            i += 2;
            prevVal = c === 43 ? '++' : '--';
          } else {
            i += n === 61 ? 2 : 1;
            prevVal = c === 43 ? '+' : '-';
          }
          prevType = 'p';
          continue;
        }
        case 91:
          braces.push((prevType === 'i' && DECLARE.has(prevVal)) || inPattern() ? 'A' : 'a');
          i++;
          prevType = 'p';
          prevVal = '[';
          continue;
        case 93:
          if (braces[braces.length - 1] === 'a' || braces[braces.length - 1] === 'A') braces.pop();
          i++;
          prevType = 'p';
          prevVal = ']';
          continue;
        case 59:
          pendingSpec = false;
          i++;
          prevType = 'p';
          prevVal = ';';
          continue;
        default:
          i++;
          prevType = 'p';
          prevVal = String.fromCharCode(c);
      }
    }
    flush(len);
    return out.join('');
  }

  Object.assign(api, {
    encode,
    decodePath,
    decodeURL,
    rewriteUrl,
    rewriteSrcset,
    rewriteCSS,
    rewriteHTML,
    rewriteJS,
    decodeEntities,
  });
  return api;
});
