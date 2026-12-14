'use strict';
// Run with: node --test
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const C = require('../client/rewrite.js');

C.origin = 'http://localhost:8080';

// Runs rewritten code in a sandbox whose virtual location/top/parent behave like the runtime.
function run(code) {
  const ctx = vm.createContext({});
  vm.runInContext(
    `
    const fakeLoc = { href: 'https://site.test/page', hostname: 'site.test', toString() { return this.href; } };
    globalThis.window = globalThis;
    globalThis.realTop = 'REAL';
    const def = (name, get, set) => {
      Object.defineProperty(Object.prototype, '__c02$' + name, { configurable: true, get, set });
      Object.defineProperty(globalThis, '__c02$' + name, { configurable: true, get, set });
    };
    globalThis.__isGlobal = true;
    const isG = (o) => o === globalThis || (o != null && Object.prototype.hasOwnProperty.call(o, '__isGlobal'));
    def('location', function () { return isG(this) ? fakeLoc : this.location; }, function (v) { if (isG(this)) fakeLoc.href = String(v); else this.location = v; });
    def('top', function () { return isG(this) ? globalThis : this.top; }, function (v) { if (!isG(this)) this.top = v; });
    def('parent', function () { return isG(this) ? globalThis : this.parent; }, function (v) { if (!isG(this)) this.parent = v; });
    globalThis.__c02$e = (s) => typeof s === 'string' ? REWRITE(s) : s;
    `,
    ctx
  );
  ctx.REWRITE = C.rewriteJS;
  return vm.runInContext(C.rewriteJS(code), ctx);
}

const compiles = (code) => new vm.Script(C.rewriteJS(code));

test('URL scheme round-trips', () => {
  const url = 'https://www.example.com:8443/a/b?c=1&d=%20#hash';
  const enc = C.encode(url);
  assert.equal(enc, '/~/https/www.example.com:8443/a/b?c=1&d=%20#hash');
  assert.equal(C.decodeURL(enc), url);
  assert.equal(C.decodeURL('http://localhost:8080' + enc), url);
  assert.equal(C.decodeURL('http://evil.test' + enc), null);
  assert.deepEqual(C.decodePath('/~mw/https/x.test/w.js'), { url: 'https://x.test/w.js', kind: 'mw' });
});

test('rewriteUrl resolves and skips special schemes', () => {
  const base = 'https://site.test/dir/page.html';
  assert.equal(C.rewriteUrl('img.png', base), '/~/https/site.test/dir/img.png');
  assert.equal(C.rewriteUrl('/root.js', base), '/~/https/site.test/root.js');
  assert.equal(C.rewriteUrl('//cdn.test/x.js', base), '/~/https/cdn.test/x.js');
  assert.equal(C.rewriteUrl('#top', base), '#top');
  assert.equal(C.rewriteUrl('data:image/png;base64,AA', base), 'data:image/png;base64,AA');
  assert.equal(C.rewriteUrl('/~/https/a.test/', base), '/~/https/a.test/');
  assert.equal(C.rewriteUrl('javascript:location.href="x"', base), 'javascript:__c02$location.href="x"');
});

test('JS: globals, members and declarations are virtualized', () => {
  assert.equal(run('location.href'), 'https://site.test/page');
  assert.equal(run('window.location.hostname'), 'site.test');
  assert.equal(run('top === window'), true);
  assert.equal(run('parent === window'), true);
});

test('JS: ordinary objects keep their properties', () => {
  assert.equal(run('const r = { top: 5, left: 1 }; r.top'), 5);
  assert.equal(run('const o = {}; o.location = "x"; o.location + JSON.stringify(o)'), 'x{"location":"x"}');
  assert.equal(run('const top = 3; const o = { top }; JSON.stringify(o)'), '{"top":3}');
  assert.equal(run('const { top, left } = { top: 7, left: 2 }; top + left'), 9);
  assert.equal(run('const { top: t = 1 } = {}; t'), 1);
  assert.equal(run('class A { top = 1; get location() { return 2 } static parent() { return 3 } } const a = new A(); a.top + a.location + A.parent()'), 6);
  assert.equal(run('const o = { get top() { return 4 }, location() { return 5 } }; o.top + o.location()'), 9);
  assert.equal(run('let n = 0; top: for (;;) { n++; break top; } n'), 1);
  assert.equal(run('var x = 1 ? top : 2; x === window'), true);
  assert.equal(run('const f = (top) => top * 2; f(21)'), 42);
  assert.equal(run('function g({ top }) { return top } g({ top: 8 })'), 8);
  assert.equal(run('const o = { f: function (a, parent) { return parent } }; o.f(1, 7)'), 7);
  assert.equal(run('const { top: o } = window; o === window'), true);
  assert.equal(run('const { top } = { top: 5 }; top'), 5);
  assert.equal(run('const { a: { top: x }, b: [parent] } = { a: { top: 3 }, b: [4] }; x + parent'), 7);
  assert.equal(run('const { top = { top: 9 } } = {}; top.top'), 9);
  assert.equal(run('let [top, { parent }] = [1, { parent: 2 }]; top + parent'), 3);
  assert.equal(run('const o = { f: (top) => top + 1, g: [1, { top: 2 }] }; o.f(1) + o.g[1].top'), 4);
  assert.equal(run('const s = `a${location.hostname}b${ {top: 1}.top }`; s'), 'asite.testb1');
  assert.equal(run('const re = /location|top/g; "top".replace(re, "x")'), 'x');
  assert.equal(run('const a = 10, b = 2, top2 = a / b / 1; top2'), 5);
  assert.equal(run('const o = { a: { top: 1 } }; o?.a?.top'), 1);
  assert.equal(run('eval("location.hostname")'), 'site.test');
  assert.equal(run('const o = { eval(x) { return x + 1 } }; o.eval(1)'), 2);
});

test('JS: assignments navigate through the accessor', () => {
  assert.equal(run('location = "https://other.test/"; location.href'), 'https://other.test/');
  assert.equal(run('window.location.href = "https://b.test/"; location.href'), 'https://b.test/');
});

test('JS: tricky syntax still compiles', () => {
  const samples = [
    'a = b / c / d; x = /=/g;',
    'if (a) { b } /foo/.test(c)',
    'const o = { location: 1, top, parent: parent, ...top, [top]: 2, "top": 3 };',
    'class X extends Y { static top; #location = 1; top() {} get parent() {} set location(v) {} static { top; } }',
    'import("x").then((top) => top.location);',
    'label: { break label; }',
    'switch (x) { case top: break; case 1: { location.href = 1; break } }',
    'x = a ? { top } : { location: top };',
    'for (const [top, parent] of pairs) use(top, parent);',
    'try { } catch (location) { location.reload() }',
    'const s = "location" + \'top\' + `parent ${top}`;',
    'var re = x.replace(/[/]top/g, ""), y = 2 / top;',
    'async function* f() { yield top; await parent; }',
    'function f() { new.target; x?.top?.(); a ?? top; b ||= parent; }',
    'return0 = { resolve: function (invocables, locals, parent, self) { return parent; } };',
    'x = { a: (top, parent) => [top, parent], b: [top, { parent }] };',
    'html = "<\\/script>" + top;',
    'f(function () { return { top: 0 } }, top)',
  ];
  for (const s of samples) assert.doesNotThrow(() => compiles(s), s);
});

test('CSS: url() and @import', () => {
  const css = 'a{background:url(img.png)} b{background:url("data:x")} c{mask:var(--m,url())} @import "s.css";';
  const out = C.rewriteCSS(css, 'https://site.test/css/main.css');
  assert.match(out, /url\("\/~\/https\/site\.test\/css\/img\.png"\)/);
  assert.match(out, /url\("data:x"\)/);
  assert.match(out, /url\(\)\)/);
  assert.match(out, /@import "\/~\/https\/site\.test\/css\/s\.css"/);
});

test('HTML: attributes, inline code, injection and CSP removal', () => {
  const html = `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="x"><title>t</title>
<script src="/app.js" integrity="sha-x"></script><script>location.href</script><style>a{background:url(/bg.png)}</style></head>
<body><a href="https://other.test/p?a=1&amp;b=2" onclick="top.location='x'">l</a><img srcset="a.png 1x, /b.png 2x">
<form action="/search"></form><!-- <a href="/c"> --><script type="application/ld+json">{"location":1}</script></body></html>`;
  const out = C.rewriteHTML(html, 'https://site.test/', { inject: '<script data-c02></script>' });
  assert.ok(out.indexOf('<script data-c02></script>') < out.indexOf('<title>'));
  assert.ok(!/Content-Security-Policy/i.test(out));
  assert.match(out, /<script src="\/~\/https\/site\.test\/app\.js"\s*>/);
  assert.ok(!/integrity/.test(out));
  assert.match(out, /<script>__c02\$location\.href<\/script>/);
  assert.match(out, /href="\/~\/https\/other\.test\/p\?a=1&amp;b=2"/);
  assert.match(out, /onclick="__c02\$top\.__c02\$location='x'"/);
  assert.match(out, /srcset="\/~\/https\/site\.test\/a\.png 1x, \/~\/https\/site\.test\/b\.png 2x"/);
  assert.match(out, /action="\/~\/https\/site\.test\/search"/);
  assert.match(out, /<!-- <a href="\/c"> -->/);
  assert.match(out, /\{"location":1\}/);
});

test('HTML: injection without a head goes before the first script', () => {
  const out = C.rewriteHTML('<p>x</p><script>1</script>', 'https://site.test/', { inject: '<i>' });
  assert.ok(out.startsWith('<i><p>'));
});
