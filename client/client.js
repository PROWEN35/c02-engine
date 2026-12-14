/*
 * C02 page runtime. Loaded first in every proxied page (and worker). It makes the page see
 * the real site's URL, origin and cookies instead of the proxy's, and keeps navigation,
 * workers and WebSockets inside the proxy.
 *
 * Rewritten scripts use __c02$location / __c02$top / __c02$parent in place of
 * location / top / parent; this file defines those.
 */
(function () {
  'use strict';
  const C = self.C02;
  if (!C) return;
  const ORIGIN = self.location.origin;
  C.origin = ORIGIN;
  const V = '__c02$';
  const cfg = self.__c02cfg || {};
  const IS_WINDOW = typeof Window !== 'undefined' && self instanceof Window;

  const define = (obj, name, desc) => {
    try {
      Object.defineProperty(obj, name, { configurable: true, ...desc });
    } catch {}
  };
  const getDesc = (obj, name) => {
    for (let o = obj; o; o = Object.getPrototypeOf(o)) {
      const d = Object.getOwnPropertyDescriptor(o, name);
      if (d) return d;
    }
    return null;
  };
  // Replaces a property's getter/setter, keeping the native ones available.
  const wrapAccessor = (proto, name, get, set) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, name);
    if (!d || (!d.get && !d.set)) return;
    define(proto, name, {
      enumerable: d.enumerable,
      get: get && d.get ? function () { return get.call(this, d.get); } : d.get,
      set: set && d.set ? function (v) { return set.call(this, v, d.set); } : d.set,
    });
  };

  function install(W, opts) {
    if (Object.prototype.hasOwnProperty.call(W, '__c02')) return;
    const realLocation = W.location;
    const nativeHref = () => realLocation.href;

    // ---------------------------------------------------------------- the real site's URL
    const targetHref = () => {
      const d = C.decodeURL(nativeHref());
      if (d) return d;
      if (opts.base) return typeof opts.base === 'function' ? opts.base() : opts.base;
      return 'about:blank';
    };
    const targetURL = () => new URL(targetHref());
    const targetOrigin = () => {
      try {
        return targetURL().origin;
      } catch {
        return 'null';
      }
    };
    const baseURL = () => {
      if (W.document) {
        const d = getDesc(W.Node.prototype, 'baseURI');
        const real = d && d.get ? d.get.call(W.document) : W.document.baseURI;
        return toTarget(real) || targetHref();
      }
      return targetHref();
    };
    // Proxy URL (absolute or path) -> real URL; leaves other values alone.
    const toTarget = (v) => {
      if (typeof v !== 'string' || !v) return v;
      const d = C.decodeURL(v);
      if (d) return d;
      if (v.startsWith(ORIGIN + '/') && !v.startsWith(ORIGIN + '/c02/')) {
        try {
          return new URL(v.slice(ORIGIN.length), targetOrigin()).href;
        } catch {}
      }
      return v;
    };
    // Always absolute: blob: and data: workers can't resolve root paths like "/~/...".
    const toProxy = (v, kind) => {
      if (v == null) return v;
      const out = C.rewriteUrl(String(v), baseURL(), kind);
      return typeof out === 'string' && out.startsWith('/~') ? ORIGIN + out : out;
    };
    const proxyNav = (url) => {
      const abs = new URL(String(url), baseURL());
      if (abs.protocol === 'http:' || abs.protocol === 'https:') return ORIGIN + C.encode(abs);
      return abs.href;
    };

    // ---------------------------------------------------------------- fake location
    const LocationProto = (W.Location || W.WorkerLocation || Object).prototype;
    const fake = Object.create(LocationProto);
    const navigate = (url, replace) => {
      const s = String(url);
      if (/^javascript:/i.test(s)) return void W.eval(C.rewriteJS(decodeURIComponent(s.slice(11))));
      const next = proxyNav(s);
      if (replace) realLocation.replace(next);
      else realLocation.assign(next);
    };
    const part = (key, settable) => ({
      enumerable: true,
      configurable: true,
      get: () => targetURL()[key],
      set: settable
        ? (v) => {
            const u = targetURL();
            u[key] = v;
            navigate(u.href);
          }
        : undefined,
    });
    Object.defineProperties(fake, {
      href: { enumerable: true, configurable: true, get: targetHref, set: (v) => navigate(v) },
      origin: part('origin', false),
      protocol: part('protocol', true),
      host: part('host', true),
      hostname: part('hostname', true),
      port: part('port', true),
      pathname: part('pathname', true),
      search: part('search', true),
      hash: { enumerable: true, configurable: true, get: () => realLocation.hash, set: (v) => (realLocation.hash = v) },
      assign: { value: (u) => navigate(u) },
      replace: { value: (u) => navigate(u, true) },
      reload: { value: () => realLocation.reload() },
      toString: { value: targetHref },
      valueOf: { value: function () { return this; } },
      ancestorOrigins: { get: () => ({ length: 0, item: () => null, contains: () => false }) },
    });
    if (typeof Symbol !== 'undefined' && Symbol.toStringTag) define(fake, Symbol.toStringTag, { value: IS_WINDOW ? 'Location' : 'WorkerLocation' });

    // ---------------------------------------------------------------- virtual window tree
    const isWindow = (o) => {
      try {
        return o != null && o.window === o;
      } catch {
        return false;
      }
    };
    const isDocument = (o) => {
      try {
        return o != null && o.nodeType === 9 && 'defaultView' in o;
      } catch {
        return false;
      }
    };
    const locationOf = (w) => {
      try {
        if (w.__c02) return w.__c02.location;
      } catch {}
      return w.location;
    };
    // A proxied page inside the C02 shell must believe it is the top window.
    const vparent = (w) => {
      try {
        const p = w.parent;
        return p !== w && p.__c02 ? p : w;
      } catch {
        return w;
      }
    };
    const vtop = (w) => {
      let cur = w;
      for (let i = 0; i < 32; i++) {
        const p = vparent(cur);
        if (p === cur) break;
        cur = p;
      }
      return cur;
    };
    const navigateWindow = (w, url) => {
      try {
        if (w.__c02) return void (w.__c02.location.href = url);
      } catch {}
      w.location = url;
    };

    const accessors = {
      location: {
        get() {
          if (this === W || isWindow(this)) return locationOf(this);
          if (isDocument(this)) return this.defaultView ? locationOf(this.defaultView) : null;
          return this.location;
        },
        set(v) {
          if (this === W || isWindow(this)) return navigateWindow(this, v);
          if (isDocument(this) && this.defaultView) return navigateWindow(this.defaultView, v);
          this.location = v;
        },
      },
      top: {
        get() {
          return this === W || isWindow(this) ? (this === W && !IS_WINDOW ? undefined : vtop(this)) : this.top;
        },
        set(v) {
          if (!(this === W || isWindow(this))) this.top = v;
        },
      },
      parent: {
        get() {
          return this === W || isWindow(this) ? (this === W && !IS_WINDOW ? undefined : vparent(this)) : this.parent;
        },
        set(v) {
          if (!(this === W || isWindow(this))) this.parent = v;
        },
      },
    };
    for (const [name, desc] of Object.entries(accessors)) {
      define(W.Object.prototype, V + name, { enumerable: false, get: desc.get, set: desc.set });
      define(W, V + name, { enumerable: false, get: desc.get, set: desc.set });
    }
    define(W, V + 'e', { enumerable: false, writable: true, value: (s) => (typeof s === 'string' ? C.rewriteJS(s) : s) });
    define(W, '__c02', { enumerable: false, value: { location: fake, target: targetHref, origin: targetOrigin, install } });

    define(W, 'origin', { get: targetOrigin, set() {} });

    // Strings passed to eval-like APIs get rewritten too.
    if (W.Function) {
      const NativeFunction = W.Function;
      const rw = (args) => {
        if (args.length) args[args.length - 1] = C.rewriteJS(String(args[args.length - 1]));
        return args;
      };
      W.Function = new Proxy(NativeFunction, {
        apply: (t, self, args) => Reflect.apply(t, self, rw(args)),
        construct: (t, args, nt) => Reflect.construct(t, rw(args), nt === W.Function ? t : nt),
      });
    }
    for (const name of ['setTimeout', 'setInterval']) {
      const native = W[name];
      if (native) {
        W[name] = function (fn, ...rest) {
          return native.call(this, typeof fn === 'string' ? C.rewriteJS(fn) : fn, ...rest);
        };
      }
    }

    // ---------------------------------------------------------------- network
    const proxyRequestURL = (u) => {
      if (u == null) return u;
      if (typeof u === 'object' && !(u instanceof W.URL)) return u; // Request objects: the service worker maps them
      const s = String(u);
      if (s.startsWith('/c02/') || s.startsWith('/~')) return ORIGIN + s;
      if (/^(?:data|blob|about):/i.test(s)) return s;
      return toProxy(s);
    };
    if (W.fetch) {
      const nativeFetch = W.fetch;
      // Request objects pass through untouched: rebuilding them breaks streaming bodies
      // (YouTube's video requests), and the service worker maps them instead.
      W.fetch = function (input, init) {
        return nativeFetch.call(this, proxyRequestURL(input), init);
      };
    }
    const nativeXhrOpen = W.XMLHttpRequest && W.XMLHttpRequest.prototype.open;
    if (W.XMLHttpRequest) {
      const XP = W.XMLHttpRequest.prototype;
      const open = XP.open;
      XP.open = function (method, url, ...rest) {
        return open.call(this, method, proxyRequestURL(url), ...rest);
      };
      wrapAccessor(XP, 'responseURL', function (get) { return toTarget(get.call(this)); });
    }
    if (W.Response) wrapAccessor(W.Response.prototype, 'url', function (get) { return toTarget(get.call(this)); });
    if (W.Request) wrapAccessor(W.Request.prototype, 'url', function (get) { return toTarget(get.call(this)); });
    if (W.navigator && W.navigator.sendBeacon) {
      const beacon = W.navigator.sendBeacon;
      W.navigator.sendBeacon = function (url, data) {
        return beacon.call(this, proxyRequestURL(url), data);
      };
    }
    if (W.EventSource) {
      W.EventSource = new Proxy(W.EventSource, {
        construct: (t, [url, init], nt) => Reflect.construct(t, [proxyRequestURL(url), init], nt === W.EventSource ? t : nt),
      });
    }
    if (W.WebSocket) {
      const NativeWS = W.WebSocket;
      const wsUrl = Object.getOwnPropertyDescriptor(NativeWS.prototype, 'url');
      const realUrls = new WeakMap();
      W.WebSocket = new Proxy(NativeWS, {
        construct(t, args, nt) {
          const [url, protocols] = args;
          const abs = new URL(String(url), baseURL());
          if (abs.protocol === 'http:') abs.protocol = 'ws:';
          if (abs.protocol === 'https:') abs.protocol = 'wss:';
          const bridge = `${ORIGIN.replace(/^http/, 'ws')}/c02/ws?url=${encodeURIComponent(abs.href)}&origin=${encodeURIComponent(targetOrigin())}`;
          const ws = Reflect.construct(t, protocols === undefined ? [bridge] : [bridge, protocols], nt === W.WebSocket ? t : nt);
          realUrls.set(ws, abs.href);
          return ws;
        },
      });
      if (wsUrl && wsUrl.get) {
        define(NativeWS.prototype, 'url', {
          enumerable: true,
          get() {
            return realUrls.get(this) || wsUrl.get.call(this);
          },
        });
      }
    }

    // ---------------------------------------------------------------- workers
    for (const name of ['Worker', 'SharedWorker']) {
      const Native = W[name];
      if (!Native) continue;
      W[name] = new Proxy(Native, {
        construct(t, args, nt) {
          const [url, options] = args;
          let next = url;
          const s = String(url);
          if (/^blob:/i.test(s) && !(options && options.type === 'module') && W.XMLHttpRequest) {
            // Blob workers: read the code, rewrite it and prepend the runtime.
            try {
              const x = new W.XMLHttpRequest();
              x.open('GET', s, false);
              x.send();
              const prelude = `self.__c02cfg=${JSON.stringify({ base: targetHref() })};importScripts(${JSON.stringify(ORIGIN + '/c02/rewrite.js')},${JSON.stringify(ORIGIN + '/c02/client.js')});\n`;
              next = W.URL.createObjectURL(new W.Blob([prelude + C.rewriteJS(x.responseText)], { type: 'text/javascript' }));
            } catch {}
          } else if (!/^(?:blob|data):/i.test(s)) {
            next = toProxy(s, options && options.type === 'module' ? 'mw' : 'w');
          }
          return Reflect.construct(t, [next, ...args.slice(1)], nt === W[name] ? t : nt);
        },
      });
    }
    if (typeof W.importScripts === 'function') {
      const imp = W.importScripts;
      W.importScripts = function (...urls) {
        return imp.apply(this, urls.map((u) => proxyRequestURL(u)));
      };
    }

    // Proxied sites must not install service workers: they would replace C02's.
    if (W.ServiceWorkerContainer) {
      const SW = W.ServiceWorkerContainer.prototype;
      SW.register = function () {
        return Promise.reject(new W.DOMException('Service workers are not available in C02.', 'SecurityError'));
      };
      SW.getRegistration = () => Promise.resolve(undefined);
      SW.getRegistrations = () => Promise.resolve([]);
      define(SW, 'controller', { get: () => null });
      define(SW, 'ready', { get: () => new Promise(() => {}) });
    }

    // ---------------------------------------------------------------- storage, kept per site
    const storagePrefix = () => `c02:${targetOrigin()}:`;
    const wrapStorage = (native) => {
      const keys = () => {
        const p = storagePrefix();
        const out = [];
        for (let i = 0; i < native.length; i++) {
          const k = native.key(i);
          if (k && k.startsWith(p)) out.push(k.slice(p.length));
        }
        return out;
      };
      const api = {
        getItem: (k) => native.getItem(storagePrefix() + k),
        setItem: (k, v) => native.setItem(storagePrefix() + k, String(v)),
        removeItem: (k) => native.removeItem(storagePrefix() + k),
        clear: () => keys().forEach((k) => native.removeItem(storagePrefix() + k)),
        key: (i) => keys()[i] ?? null,
      };
      return new Proxy(native, {
        get(t, p) {
          if (p === 'length') return keys().length;
          if (Object.prototype.hasOwnProperty.call(api, p)) return api[p];
          if (typeof p === 'string' && !(p in t)) {
            const v = native.getItem(storagePrefix() + p);
            return v === null ? undefined : v;
          }
          const v = Reflect.get(t, p);
          return typeof v === 'function' ? v.bind(t) : v;
        },
        set(t, p, v) {
          if (typeof p === 'string') native.setItem(storagePrefix() + p, String(v));
          return true;
        },
        has: (t, p) => (typeof p === 'string' && native.getItem(storagePrefix() + p) !== null) || p in t,
        deleteProperty(t, p) {
          native.removeItem(storagePrefix() + String(p));
          return true;
        },
        ownKeys: () => keys(),
        getOwnPropertyDescriptor(t, p) {
          const v = native.getItem(storagePrefix() + String(p));
          return v === null ? undefined : { value: v, writable: true, enumerable: true, configurable: true };
        },
      });
    };
    for (const name of ['localStorage', 'sessionStorage']) {
      try {
        const native = W[name];
        if (native) {
          const wrapped = wrapStorage(native);
          define(W, name, { get: () => wrapped });
        }
      } catch {}
    }
    if (W.IDBFactory) {
      const F = W.IDBFactory.prototype;
      const prefix = () => `c02:${targetOrigin()}:`;
      const open = F.open;
      const del = F.deleteDatabase;
      const list = F.databases;
      F.open = function (name, ...rest) {
        return open.call(this, prefix() + name, ...rest);
      };
      F.deleteDatabase = function (name, ...rest) {
        return del.call(this, prefix() + name, ...rest);
      };
      if (list) {
        F.databases = function () {
          return list.call(this).then((dbs) => dbs.filter((d) => d.name.startsWith(prefix())).map((d) => ({ ...d, name: d.name.slice(prefix().length) })));
        };
      }
      if (W.IDBDatabase) wrapAccessor(W.IDBDatabase.prototype, 'name', function (get) { return get.call(this).replace(prefix(), ''); });
    }

    if (!W.document) return;

    // ---------------------------------------------------------------- document
    const D = W.Document.prototype;
    wrapAccessor(D, 'URL', () => targetHref());
    wrapAccessor(D, 'documentURI', () => targetHref());
    wrapAccessor(D, 'referrer', function (get) {
      const r = get.call(this);
      if (!r) return r;
      const d = C.decodeURL(r);
      if (d) return d;
      return r.startsWith(ORIGIN) ? '' : r;
    });
    wrapAccessor(D, 'domain', () => targetURL().hostname, () => {});
    wrapAccessor(W.Node.prototype, 'baseURI', function (get) { return toTarget(get.call(this)); });

    // document.cookie comes from the server-side jar (sync, like the real thing).
    const syncCookie = (method, body) => {
      try {
        const x = new W.XMLHttpRequest();
        nativeXhrOpen.call(x, method, '/c02/cookie?url=' + encodeURIComponent(targetHref()), false);
        x.send(body ?? null);
        return x.status === 200 ? x.responseText : '';
      } catch {
        return '';
      }
    };
    let cookieCache = typeof cfg.cookie === 'string' && W === self ? cfg.cookie : null;
    let cookieAt = cookieCache === null ? 0 : Date.now();
    wrapAccessor(
      D,
      'cookie',
      function () {
        if (Date.now() - cookieAt > 1000) {
          cookieCache = syncCookie('GET');
          cookieAt = Date.now();
        }
        return cookieCache;
      },
      function (v) {
        cookieCache = syncCookie('POST', String(v));
        cookieAt = Date.now();
      }
    );

    const frameDesc = getDesc(W, 'frameElement');
    define(W, 'frameElement', {
      get() {
        if (vparent(W) === W) return null;
        return frameDesc && frameDesc.get ? frameDesc.get.call(W) : null;
      },
    });

    // ---------------------------------------------------------------- URL attributes
    const URL_PROPS = [
      ['HTMLAnchorElement', 'href'], ['HTMLAreaElement', 'href'], ['HTMLLinkElement', 'href'], ['HTMLBaseElement', 'href'],
      ['HTMLScriptElement', 'src'], ['HTMLImageElement', 'src'], ['HTMLIFrameElement', 'src'], ['HTMLFrameElement', 'src'],
      ['HTMLEmbedElement', 'src'], ['HTMLSourceElement', 'src'], ['HTMLTrackElement', 'src'], ['HTMLMediaElement', 'src'],
      ['HTMLInputElement', 'src'], ['HTMLFormElement', 'action'], ['HTMLButtonElement', 'formAction'],
      ['HTMLInputElement', 'formAction'], ['HTMLVideoElement', 'poster'], ['HTMLObjectElement', 'data'],
    ];
    for (const [ctor, prop] of URL_PROPS) {
      const P = W[ctor] && W[ctor].prototype;
      wrapAccessor(
        P,
        prop,
        function (get) { return toTarget(get.call(this)); },
        function (v, set) { return set.call(this, /^(?:about:|#)/i.test(String(v)) ? v : toProxy(v)); }
      );
    }
    for (const ctor of ['HTMLMediaElement', 'HTMLImageElement']) {
      if (W[ctor]) wrapAccessor(W[ctor].prototype, 'currentSrc', function (get) { return toTarget(get.call(this)); });
    }
    for (const ctor of ['HTMLImageElement', 'HTMLSourceElement']) {
      if (W[ctor]) {
        wrapAccessor(W[ctor].prototype, 'srcset', function (get) { return get.call(this).replace(/\/~(?:w|mw)?\/https?\/[^\s,]+/g, (m) => C.decodeURL(m) || m); },
          function (v, set) { return set.call(this, C.rewriteSrcset(String(v), baseURL())); });
      }
    }
    // Link parts (a.pathname etc.) come from the real URL.
    for (const ctor of ['HTMLAnchorElement', 'HTMLAreaElement']) {
      const P = W[ctor] && W[ctor].prototype;
      if (!P) continue;
      for (const key of ['protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash', 'origin', 'username', 'password']) {
        const d = Object.getOwnPropertyDescriptor(P, key);
        if (!d) continue;
        define(P, key, {
          enumerable: d.enumerable,
          get() {
            try {
              return new URL(this.href)[key];
            } catch {
              return d.get.call(this);
            }
          },
          set: key === 'origin' ? undefined : function (v) {
            try {
              const u = new URL(this.href);
              u[key] = v;
              this.href = u.href;
            } catch {
              d.set.call(this, v);
            }
          },
        });
      }
    }

    const urlAttr = (el, n) =>
      n === 'href' || n === 'src' || n === 'action' || n === 'formaction' || n === 'poster' || n === 'background' || n === 'xlink:href' ||
      (n === 'data' && el.tagName === 'OBJECT');
    const E = W.Element.prototype;
    const setAttr = E.setAttribute;
    const getAttr = E.getAttribute;
    const fixAttr = (el, name, value) => {
      const n = String(name).toLowerCase();
      const v = String(value);
      if (urlAttr(el, n)) return /^(?:about:|#)/i.test(v) ? v : toProxy(v);
      if (n === 'srcset' || n === 'imagesrcset') return C.rewriteSrcset(v, baseURL());
      if (n === 'style') return C.rewriteCSS(v, baseURL());
      if (n.length > 2 && n.startsWith('on')) return C.rewriteJS(v);
      if (n === 'srcdoc') return srcdoc(v);
      return value;
    };
    E.setAttribute = function (name, value) {
      const n = String(name).toLowerCase();
      if (n === 'integrity' || (n === 'nonce' && this.tagName === 'SCRIPT')) return;
      return setAttr.call(this, name, fixAttr(this, name, value));
    };
    E.getAttribute = function (name) {
      const v = getAttr.call(this, name);
      if (v && urlAttr(this, String(name).toLowerCase())) {
        const d = C.decodeURL(v);
        if (d) return d;
      }
      return v;
    };
    if (E.setAttributeNS) {
      const setNS = E.setAttributeNS;
      E.setAttributeNS = function (ns, name, value) {
        return setNS.call(this, ns, name, fixAttr(this, String(name).replace(/^.*:/, '') === 'href' ? 'href' : name, value));
      };
    }

    // ---------------------------------------------------------------- HTML insertion
    const injectFor = (base) =>
      `<script data-c02>self.__c02cfg=${JSON.stringify({ base }).replace(/</g, '\\u003c')}</script><script data-c02 src="/c02/rewrite.js"></script><script data-c02 src="/c02/client.js"></script>`;
    const fragment = (html) => (typeof html === 'string' && html.indexOf('<') !== -1 ? C.rewriteHTML(html, baseURL(), { srcdocInject: injectFor }) : html);
    const srcdoc = (html) => C.rewriteHTML(String(html), baseURL(), { inject: injectFor(baseURL()), srcdocInject: injectFor });
    wrapAccessor(E, 'innerHTML', null, function (v, set) { return set.call(this, this.tagName === 'SCRIPT' ? C.rewriteJS(String(v)) : fragment(v)); });
    wrapAccessor(E, 'outerHTML', null, function (v, set) { return set.call(this, fragment(v)); });
    if (W.ShadowRoot) wrapAccessor(W.ShadowRoot.prototype, 'innerHTML', null, function (v, set) { return set.call(this, fragment(v)); });
    if (E.insertAdjacentHTML) {
      const iah = E.insertAdjacentHTML;
      E.insertAdjacentHTML = function (pos, html) {
        return iah.call(this, pos, fragment(html));
      };
    }
    if (E.setHTMLUnsafe) {
      const shu = E.setHTMLUnsafe;
      E.setHTMLUnsafe = function (html, ...rest) {
        return shu.call(this, fragment(html), ...rest);
      };
    }
    for (const name of ['write', 'writeln']) {
      const native = D[name];
      D[name] = function (...parts) {
        return native.call(this, fragment(parts.join('')));
      };
    }
    if (W.Range && W.Range.prototype.createContextualFragment) {
      const ccf = W.Range.prototype.createContextualFragment;
      W.Range.prototype.createContextualFragment = function (html) {
        return ccf.call(this, fragment(html));
      };
    }
    if (W.HTMLIFrameElement) wrapAccessor(W.HTMLIFrameElement.prototype, 'srcdoc', null, function (v, set) { return set.call(this, srcdoc(v)); });

    // Inline scripts created from code strings.
    const isScript = (el) => el && el.tagName === 'SCRIPT';
    if (W.HTMLScriptElement) wrapAccessor(W.HTMLScriptElement.prototype, 'text', null, function (v, set) { return set.call(this, C.rewriteJS(String(v))); });
    wrapAccessor(W.Node.prototype, 'textContent', null, function (v, set) { return set.call(this, isScript(this) ? C.rewriteJS(String(v)) : v); });
    if (W.HTMLElement) wrapAccessor(W.HTMLElement.prototype, 'innerText', null, function (v, set) { return set.call(this, isScript(this) ? C.rewriteJS(String(v)) : v); });
    const N = W.Node.prototype;
    const appendChild = N.appendChild;
    N.appendChild = function (child) {
      if (isScript(this) && child && child.nodeType === 3) child.data = C.rewriteJS(child.data);
      return appendChild.call(this, child);
    };

    // Same-origin about:blank frames created by the page get the runtime too.
    const ensureChild = (w) => {
      try {
        if (!w || Object.prototype.hasOwnProperty.call(w, '__c02')) return;
        const href = w.location.href;
        if (href === 'about:blank' || href === 'about:srcdoc') install(w, { base: () => targetHref() });
      } catch {}
    };
    if (W.HTMLIFrameElement) {
      const IF = W.HTMLIFrameElement.prototype;
      wrapAccessor(IF, 'contentWindow', function (get) {
        const w = get.call(this);
        ensureChild(w);
        return w;
      });
      wrapAccessor(IF, 'contentDocument', function (get) {
        const d = get.call(this);
        if (d) ensureChild(d.defaultView);
        return d;
      });
    }

    // ---------------------------------------------------------------- navigation
    const nativeOpen = W.open;
    W.open = function (url, ...rest) {
      return nativeOpen.call(this, url == null || url === '' ? url : proxyNav(url), ...rest);
    };
    const H = W.History && W.History.prototype;
    if (H) {
      for (const name of ['pushState', 'replaceState']) {
        const native = H[name];
        H[name] = function (state, title, url) {
          if (url == null) return native.call(this, state, title);
          const next = proxyNav(url);
          // Last line of defence for YouTube watch pages reached without a click (see below).
          if (W.parent !== W && /^\/~\/https\/(?:www\.|m\.)?youtube\.com\/(?:watch|shorts\/|live\/)/.test(next.slice(ORIGIN.length))) {
            W.top.location.href = next;
            return;
          }
          return native.call(this, state, title, next);
        };
      }
    }
    // Links and forms that escaped rewriting, and _top/_parent targets that would leave C02.
    const fixTarget = (el) => {
      const t = (getAttr.call(el, 'target') || '').toLowerCase();
      if ((t === '_top' || t === '_parent') && vparent(W) === W) setAttr.call(el, 'target', '_self');
    };
    const fixLink = (a) => {
      const raw = getAttr.call(a, 'href');
      if (raw && !raw.startsWith('#') && !raw.startsWith('/~') && !/^(?:javascript|mailto|tel|data|blob):/i.test(raw)) {
        setAttr.call(a, 'href', toProxy(raw));
      }
      fixTarget(a);
    };
    // YouTube's watch page crashes the tab inside an iframe (a browser bug), so inside the C02
    // shell, video links open as a full page before YouTube's own router can draw it in-frame.
    const framed = W.parent !== W;
    const YT_WATCH = /^https:\/\/(?:www\.|m\.)?youtube\.com\/(?:watch|shorts\/|live\/)/;
    const leaveFrame = (url) => {
      try {
        W.top.location.href = proxyNav(url);
      } catch {}
    };
    const onClick = (e) => {
      const a = e.target && e.target.closest && e.target.closest('a[href], area[href]');
      if (!a) return;
      if (framed && e.type === 'click' && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0) {
        const href = a.href;
        if (YT_WATCH.test(href)) {
          e.preventDefault();
          e.stopImmediatePropagation();
          return leaveFrame(href);
        }
      }
      fixLink(a);
    };
    W.addEventListener('click', onClick, true);
    W.addEventListener('auxclick', onClick, true);
    if (framed) {
      W.addEventListener('yt-navigate-start', (e) => {
        const url = e.detail && e.detail.url;
        if (url && YT_WATCH.test(new URL(url, targetHref()).href)) {
          e.stopImmediatePropagation();
          leaveFrame(new URL(url, targetHref()).href);
        }
      }, true);
    }
    const fixForm = (f) => {
      const raw = getAttr.call(f, 'action');
      if (raw && !raw.startsWith('/~') && !/^javascript:/i.test(raw)) setAttr.call(f, 'action', toProxy(raw));
      fixTarget(f);
    };
    W.document.addEventListener('submit', (e) => e.target && fixForm(e.target), true);
    if (W.HTMLFormElement) {
      const submit = W.HTMLFormElement.prototype.submit;
      W.HTMLFormElement.prototype.submit = function () {
        fixForm(this);
        return submit.call(this);
      };
    }

    // ---------------------------------------------------------------- messaging
    const nativePost = W.postMessage;
    define(W, 'postMessage', {
      writable: true,
      value: function (message, targetOrigin, transfer) {
        if (targetOrigin && typeof targetOrigin === 'object') return nativePost.call(this, message, { ...targetOrigin, targetOrigin: '*' });
        return nativePost.call(this, message, targetOrigin === undefined ? targetOrigin : '*', transfer);
      },
    });
    if (W.MessageEvent) {
      wrapAccessor(W.MessageEvent.prototype, 'origin', function (get) {
        const o = get.call(this);
        if (o !== ORIGIN) return o;
        try {
          const src = this.source;
          if (src && src.__c02) return src.__c02.origin();
        } catch {}
        return targetOrigin();
      });
    }

    // Our <script data-c02> tags have done their job.
    if (W === self) {
      for (const s of W.document.querySelectorAll('script[data-c02]')) s.remove();
    }

    // Opened full-window (outside the C02 shell, e.g. YouTube videos): offer a way back.
    if (W === self && W.parent === W) {
      const addPill = () => {
        if (!W.document.body) return;
        const host = W.document.createElement('c02-return');
        const root = host.attachShadow({ mode: 'closed' });
        root.innerHTML = `<style>
          a{position:fixed;left:14px;bottom:14px;z-index:2147483647;display:flex;align-items:center;gap:8px;height:36px;padding:0 14px 0 10px;
            border:1px solid rgba(255,255,255,.14);border-radius:999px;background:rgba(12,12,18,.82);color:#f2f2f5;
            font:600 13px/1 Inter,system-ui,sans-serif;text-decoration:none;backdrop-filter:blur(14px);box-shadow:0 8px 30px rgba(0,0,0,.45);
            opacity:.55;transition:opacity .2s,transform .2s cubic-bezier(.22,1,.36,1)}
          a:hover{opacity:1;transform:translateY(-2px)} a:active{transform:scale(.96)}
          i{font:italic 400 20px/1 "Great Vibes",Georgia,serif;text-shadow:0 0 10px #b9a8ff}
        </style><a href="/" title="Back to your C02 tabs"><i>C</i>Back to C02</a>`;
        W.document.documentElement.appendChild(host);
      };
      if (W.document.readyState === 'loading') W.document.addEventListener('DOMContentLoaded', addPill);
      else addPill();
    }
  }

  install(self, { base: cfg.base });
})();
