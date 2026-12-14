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
  // Privacy modes from the server. Without them, assume the most private ones.
  const PRIV = Object.assign({ fp: true, cookies: false, seed: 0 }, cfg.privacy || {});
  const SEC = Object.assign({ perms: true, redirects: true }, cfg.security || {});
  const COOKIE_SYNC_CFG = cfg.cookieSync !== false;

  // Approximate registrable domain ("eTLD+1"), the same rule as the server's cookie jar.
  const TWO_PART_SUFFIX = new Set(['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go']);
  const siteOfHost = (hostname) => {
    const parts = hostname.toLowerCase().split('.');
    if (parts.length <= 2 || /^[\d.]+$/.test(hostname) || hostname.includes(':')) return hostname.toLowerCase();
    const take = parts[parts.length - 1].length === 2 && TWO_PART_SUFFIX.has(parts[parts.length - 2]) ? 3 : 2;
    return parts.slice(-take).join('.');
  };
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

  // ---------------------------------------------------------------- fingerprint protection
  // Patched functions pass for native code: scripts that look for tampering see nothing, so
  // "this browser lies" can't become a fingerprint of its own.
  const NATIVE_NAMES = new WeakMap();
  function hideOverrides(W) {
    const F = W.Function && W.Function.prototype;
    if (!F || NATIVE_NAMES.has(F.toString)) return;
    const real = F.toString;
    const toString = function toString() {
      const name = typeof this === 'function' ? NATIVE_NAMES.get(this) : undefined;
      return name === undefined ? real.call(this) : 'function ' + name + '() { [native code] }';
    };
    NATIVE_NAMES.set(toString, 'toString');
    define(F, 'toString', { writable: true, value: toString });
  }
  // Makes the things trackers measure either generic (hardware, screen, languages, GPU name,
  // client hints) or slightly noisy (canvas, audio). The noise is the same for a site for as
  // long as the server runs, so repeated reads match (scripts check for that), but it
  // differs between sites and between runs, so the readouts can't link you across them.
  // Big canvases (games, editors) are left alone: fingerprinting uses small ones.
  function protectFingerprint(W, host) {
    hideOverrides(W);
    // Like define(), but the new getter or function passes as native code.
    const defineNative = (obj, name, desc) => {
      if (desc.get) NATIVE_NAMES.set(desc.get, 'get ' + name);
      if (typeof desc.value === 'function') NATIVE_NAMES.set(desc.value, name);
      define(obj, name, desc);
    };
    let seed = (PRIV.seed ^ 0x9e3779b9) >>> 0;
    for (let i = 0; i < host.length; i++) seed = Math.imul(seed ^ host.charCodeAt(i), 0x01000193) >>> 0;
    const hash = (n) => {
      let x = (seed ^ Math.imul(n, 0x9e3779b1)) >>> 0;
      x = Math.imul(x ^ (x >>> 16), 0x45d9f3b) >>> 0;
      x = Math.imul(x ^ (x >>> 16), 0x45d9f3b) >>> 0;
      return (x ^ (x >>> 16)) >>> 0;
    };
    const getter = (proto, name, value) => {
      if (!proto || !(name in proto)) return;
      defineNative(proto, name, { enumerable: true, get: typeof value === 'function' ? value : () => value });
    };

    // Hardware and locale.
    const NavProto = (W.Navigator || W.WorkerNavigator || {}).prototype;
    const languages = Object.freeze(['en-US', 'en']);
    getter(NavProto, 'hardwareConcurrency', 4);
    getter(NavProto, 'deviceMemory', 8);
    getter(NavProto, 'language', 'en-US');
    getter(NavProto, 'languages', () => languages);
    if (NavProto && 'getBattery' in NavProto) defineNative(NavProto, 'getBattery', { value: undefined, writable: true });
    if (W.NetworkInformation) {
      const NI = W.NetworkInformation.prototype;
      getter(NI, 'rtt', 100);
      getter(NI, 'downlink', 10);
      getter(NI, 'effectiveType', '4g');
      getter(NI, 'saveData', false);
    }
    // Client hints: only the low-detail values a site gets without asking.
    if (W.NavigatorUAData && W.NavigatorUAData.prototype.getHighEntropyValues) {
      const P = W.NavigatorUAData.prototype;
      const real = P.getHighEntropyValues;
      defineNative(P, 'getHighEntropyValues', {
        writable: true,
        value: function (hints) {
          return real.call(this, hints).then((v) => {
            const major = (b) => b.map((x) => ({ brand: x.brand, version: String(parseInt(x.version, 10) || 0) + '.0.0.0' }));
            const out = { ...v };
            if ('architecture' in out) out.architecture = 'x86';
            if ('bitness' in out) out.bitness = '64';
            if ('model' in out) out.model = '';
            if ('platformVersion' in out) out.platformVersion = '10.0.0';
            if ('wow64' in out) out.wow64 = false;
            if ('formFactors' in out) out.formFactors = ['Desktop'];
            if (out.fullVersionList) out.fullVersionList = major(out.fullVersionList);
            if ('uaFullVersion' in out) out.uaFullVersion = String(parseInt(out.uaFullVersion, 10) || 0) + '.0.0.0';
            return out;
          });
        },
      });
    }

    // Screen: a common size (never smaller than the window).
    if (W.Screen) {
      const S = W.Screen.prototype;
      const width = () => Math.max(1920, W.outerWidth || 0);
      const height = () => Math.max(1080, W.outerHeight || 0);
      getter(S, 'width', width);
      getter(S, 'height', height);
      getter(S, 'availWidth', width);
      getter(S, 'availHeight', () => height() - 40);
      getter(S, 'availLeft', 0);
      getter(S, 'availTop', 0);
      getter(S, 'colorDepth', 24);
      getter(S, 'pixelDepth', 24);
    }

    // Camera and microphone IDs: the proxy's origin is shared by every site, so the IDs the
    // browser hands out would be the same everywhere. Hide them until the site has permission.
    if (W.MediaDevices && W.MediaDevices.prototype.enumerateDevices) {
      const P = W.MediaDevices.prototype;
      const real = P.enumerateDevices;
      defineNative(P, 'enumerateDevices', {
        writable: true,
        value: function () {
          return real.call(this).then((list) =>
            list.map((d) => (d.label ? d : { deviceId: '', groupId: '', kind: d.kind, label: '', toJSON() { return { deviceId: '', groupId: '', kind: d.kind, label: '' }; } }))
          );
        },
      });
    }

    // Canvas: flip the lowest bit of about 1 in 64 pixels' colour.
    const MAX_NOISY = 1 << 20; // pixels
    const noise = (data) => {
      for (let p = 0, n = data.length >> 2; p < n; p++) {
        const h = hash(p);
        if ((h & 63) !== 0) continue;
        const i = (p << 2) + ((h >>> 6) % 3);
        if (data[(p << 2) + 3] !== 0) data[i] ^= 1;
      }
      return data;
    };
    const C2D = W.CanvasRenderingContext2D && W.CanvasRenderingContext2D.prototype;
    const OC2D = W.OffscreenCanvasRenderingContext2D && W.OffscreenCanvasRenderingContext2D.prototype;
    const realGetImageData = new Map(); // per context type, for our own reads
    for (const P of [C2D, OC2D]) {
      if (!P || !P.getImageData) continue;
      const real = P.getImageData;
      realGetImageData.set(P, real);
      defineNative(P, 'getImageData', {
        writable: true,
        value: function (...args) {
          const img = real.apply(this, args);
          if (img.width * img.height <= MAX_NOISY) noise(img.data);
          return img;
        },
      });
    }
    // Exports go through a noisy copy (works for WebGL canvases too).
    const noisyCopy = (canvas) => {
      const w = canvas.width;
      const h = canvas.height;
      if (!w || !h || w * h > MAX_NOISY) return null;
      const copy = W.document ? W.document.createElement('canvas') : new W.OffscreenCanvas(w, h);
      copy.width = w;
      copy.height = h;
      const ctx = copy.getContext('2d');
      ctx.drawImage(canvas, 0, 0);
      const img = (realGetImageData.get(Object.getPrototypeOf(ctx)) || ctx.getImageData).call(ctx, 0, 0, w, h);
      ctx.putImageData(new W.ImageData(noise(img.data), w, h), 0, 0);
      return copy;
    };
    if (W.HTMLCanvasElement) {
      const P = W.HTMLCanvasElement.prototype;
      const toDataURL = P.toDataURL;
      const toBlob = P.toBlob;
      defineNative(P, 'toDataURL', {
        writable: true,
        value: function (...args) {
          let copy = null;
          try {
            copy = noisyCopy(this);
          } catch {}
          return toDataURL.apply(copy || this, args);
        },
      });
      defineNative(P, 'toBlob', {
        writable: true,
        value: function (...args) {
          let copy = null;
          try {
            copy = noisyCopy(this);
          } catch {}
          return toBlob.apply(copy || this, args);
        },
      });
    }
    if (W.OffscreenCanvas && W.OffscreenCanvas.prototype.convertToBlob) {
      const P = W.OffscreenCanvas.prototype;
      const convert = P.convertToBlob;
      defineNative(P, 'convertToBlob', {
        writable: true,
        value: function (...args) {
          let copy = null;
          try {
            copy = noisyCopy(this);
          } catch {}
          return convert.apply(copy || this, args);
        },
      });
    }

    // Text measuring (font fingerprinting): widths shift by a few millionths, per site.
    if (W.TextMetrics) {
      const scale = 1 + ((hash(7) % 2001) - 1000) * 1e-8;
      for (const name of ['width', 'actualBoundingBoxLeft', 'actualBoundingBoxRight', 'actualBoundingBoxAscent', 'actualBoundingBoxDescent']) {
        const d = Object.getOwnPropertyDescriptor(W.TextMetrics.prototype, name);
        if (d && d.get) {
          const real = d.get;
          defineNative(W.TextMetrics.prototype, name, { enumerable: true, get: function () { return real.call(this) * scale; } });
        }
      }
    }

    // Installed fonts and keyboard layout are not shared.
    if (typeof W.queryLocalFonts === 'function') {
      defineNative(W, 'queryLocalFonts', { writable: true, value: function queryLocalFonts() { return Promise.resolve([]); } });
    }
    if (W.Keyboard && W.Keyboard.prototype.getLayoutMap) {
      defineNative(W.Keyboard.prototype, 'getLayoutMap', {
        writable: true,
        value: function getLayoutMap() {
          return Promise.reject(new W.DOMException('Not allowed', 'NotAllowedError'));
        },
      });
    }

    // Text-to-speech voices: only the online voices every Chrome has, not the ones installed here.
    if (W.SpeechSynthesis && W.SpeechSynthesis.prototype.getVoices) {
      const real = W.SpeechSynthesis.prototype.getVoices;
      defineNative(W.SpeechSynthesis.prototype, 'getVoices', {
        writable: true,
        value: function getVoices() {
          return real.call(this).filter((v) => !v.localService);
        },
      });
    }

    // JS heap size limit hints at installed memory.
    if (W.performance && 'memory' in W.performance) {
      const memory = Object.freeze({ jsHeapSizeLimit: 4294705152, totalJSHeapSize: 35000000, usedJSHeapSize: 25000000 });
      const P = Object.getPrototypeOf(W.performance);
      if (P && Object.getOwnPropertyDescriptor(P, 'memory')) defineNative(P, 'memory', { enumerable: true, get: () => memory });
    }

    // WebGPU adapter info names the real GPU: match the WebGL answer instead.
    if (W.GPUAdapterInfo) {
      const P = W.GPUAdapterInfo.prototype;
      const fake = { vendor: 'intel', architecture: 'gen-9', device: '', description: '' };
      for (const name of Object.keys(fake)) {
        if (Object.getOwnPropertyDescriptor(P, name)) defineNative(P, name, { enumerable: true, get: () => fake[name] });
      }
    }

    // Installed fonts: FontFace with local() only finds fonts every Windows and Mac PC has.
    if (W.FontFace) {
      const COMMON = new Set(['arial', 'arial black', 'calibri', 'cambria', 'comic sans ms', 'consolas', 'courier new', 'georgia', 'helvetica', 'impact', 'segoe ui', 'tahoma', 'times new roman', 'trebuchet ms', 'verdana']);
      const filter = (src) =>
        typeof src === 'string'
          ? src.replace(/local\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, name) => (COMMON.has(name.trim().toLowerCase()) ? m : 'local("c02-hidden-font")'))
          : src;
      const Native = W.FontFace;
      const Wrapped = new Proxy(Native, {
        construct(t, args, nt) {
          if (args.length > 1) args[1] = filter(args[1]);
          return Reflect.construct(t, args, nt === Wrapped ? t : nt);
        },
      });
      defineNative(W, 'FontFace', { writable: true, value: Wrapped });
    }

    // WebGL: report a common GPU instead of yours.
    const GL_VENDOR = 'Google Inc. (Intel)';
    const GL_RENDERER = 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)';
    for (const name of ['WebGLRenderingContext', 'WebGL2RenderingContext']) {
      const P = W[name] && W[name].prototype;
      if (!P) continue;
      const realRead = P.readPixels;
      defineNative(P, 'readPixels', {
        writable: true,
        value: function (...args) {
          const r = realRead.apply(this, args);
          const out = args[6];
          if (out && out.BYTES_PER_ELEMENT === 1 && out.length <= MAX_NOISY * 4 && args[2] * args[3] <= MAX_NOISY) noise(out);
          return r;
        },
      });
      const real = P.getParameter;
      defineNative(P, 'getParameter', {
        writable: true,
        value: function (p) {
          if (p === 0x9245) return GL_VENDOR; // UNMASKED_VENDOR_WEBGL
          if (p === 0x9246) return GL_RENDERER; // UNMASKED_RENDERER_WEBGL
          return real.call(this, p);
        },
      });
    }

    // Audio: a tiny, inaudible offset (around -140 dB) on every 100th sample, once per buffer.
    if (W.AudioBuffer) {
      const P = W.AudioBuffer.prototype;
      const real = P.getChannelData;
      const done = new WeakMap();
      const noisyChannel = (buffer, channel) => {
        const data = real.call(buffer, channel);
        let seen = done.get(buffer);
        if (!seen) done.set(buffer, (seen = new Set()));
        if (!seen.has(channel)) {
          seen.add(channel);
          for (let i = hash(channel) % 100; i < data.length; i += 100) data[i] += ((hash(i) & 1) * 2 - 1) * 1e-7;
        }
        return data;
      };
      defineNative(P, 'getChannelData', { writable: true, value: function (channel) { return noisyChannel(this, channel); } });
      if (P.copyFromChannel) {
        const copyFrom = P.copyFromChannel;
        defineNative(P, 'copyFromChannel', {
          writable: true,
          value: function (dest, channel, start) {
            noisyChannel(this, channel);
            return copyFrom.call(this, dest, channel, start);
          },
        });
      }
    }
    if (W.AnalyserNode) {
      const P = W.AnalyserNode.prototype;
      const real = P.getFloatFrequencyData;
      defineNative(P, 'getFloatFrequencyData', {
        writable: true,
        value: function (array) {
          real.call(this, array);
          for (let i = 0; i < array.length; i++) if (isFinite(array[i])) array[i] += ((hash(i) & 3) - 1.5) * 1e-4;
        },
      });
    }
  }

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
    if (PRIV.fp) {
      let host = '';
      try {
        host = targetURL().hostname;
      } catch {}
      try {
        protectFingerprint(W, host);
      } catch {}
    }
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
    // ---------------------------------------------------------------- redirects
    // A page that sends you to another site on its own, without a click (a timer, an ad
    // script, an auto-submitted form, a meta refresh), asks first. Inside the C02 shell the
    // shell shows the question; a full-window page uses confirm().
    // Pending navigations by a random one-time id: only the shell, which got the id, can
    // release one. (event.source can't tell: the page's postMessage wrapper changes it.)
    const pendingNav = new Map();
    const newNavId = () => Array.from(W.crypto.getRandomValues(new Uint32Array(4)), (n) => n.toString(36)).join('');
    const nativeConfirm = IS_WINDOW ? W.confirm : null;
    const userActive = () => {
      try {
        return Boolean(W.navigator.userActivation && W.navigator.userActivation.isActive);
      } catch {
        return false;
      }
    };
    const leavesSite = (href) => {
      try {
        const u = new URL(href, baseURL());
        return /^https?:$/.test(u.protocol) && siteOfHost(u.hostname) !== siteOfHost(targetURL().hostname);
      } catch {
        return false;
      }
    };
    // True if the navigation waits for you; go() runs it once you agree.
    const askBeforeLeaving = (href, go) => {
      if (!SEC.redirects || !IS_WINDOW || vparent(W) !== W || userActive() || !leavesSite(href)) return false;
      const to = new URL(href, baseURL());
      if (W.top !== W) {
        const id = newNavId();
        pendingNav.set(id, go);
        try {
          W.top.postMessage({ c02: 'redirect', id, url: to.href }, ORIGIN);
        } catch {
          return false;
        }
      } else if (nativeConfirm && nativeConfirm.call(W, `${targetURL().hostname} wants to send you to ${to.hostname}. Go there?`)) {
        go();
      }
      return true;
    };
    if (IS_WINDOW) {
      // The shell's answer.
      W.addEventListener(
        'message',
        (e) => {
          const d = e.data;
          if (!d || d.c02 !== 'redirect-go' || W.top === W || typeof d.id !== 'string') return;
          e.stopImmediatePropagation();
          const go = pendingNav.get(d.id);
          pendingNav.delete(d.id);
          if (go) go();
        },
        true
      );
    }

    const navigate = (url, replace) => {
      const s = String(url);
      if (/^javascript:/i.test(s)) return void W.eval(C.rewriteJS(decodeURIComponent(s.slice(11))));
      const next = proxyNav(s);
      const go = () => (replace ? realLocation.replace(next) : realLocation.assign(next));
      if (askBeforeLeaving(new URL(s, baseURL()).href, go)) return;
      go();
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
              const prelude = `self.__c02cfg=${JSON.stringify({ base: targetHref(), privacy: PRIV, security: SEC })};importScripts(${JSON.stringify(ORIGIN + '/c02/rewrite.js')},${JSON.stringify(ORIGIN + '/c02/client.js')});\n`;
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

    // Every proxied site shares one origin, so a permission given to one would go to all of them.
    // The server's Permissions-Policy covers camera, location and the rest; notifications and
    // push messages aren't part of it, so they are refused here.
    if (SEC.perms) {
      if (W.Notification) {
        const denied = () => 'denied';
        NATIVE_NAMES.set(denied, 'get permission');
        define(W.Notification, 'permission', { enumerable: true, get: denied });
        define(W.Notification, 'requestPermission', {
          writable: true,
          value: function requestPermission(callback) {
            askShell('notifications');
            if (typeof callback === 'function') callback('denied');
            return Promise.resolve('denied');
          },
        });
        NATIVE_NAMES.set(W.Notification.requestPermission, 'requestPermission');
      }
      // A notification permission given to an allowed site belongs to the whole proxy origin,
      // so blocked sites can't show notifications at all.
      if (W.ServiceWorkerRegistration && W.ServiceWorkerRegistration.prototype.showNotification) {
        define(W.ServiceWorkerRegistration.prototype, 'showNotification', {
          writable: true,
          value: function showNotification() {
            return Promise.reject(new W.TypeError('No notification permission has been granted for this origin.'));
          },
        });
        NATIVE_NAMES.set(W.ServiceWorkerRegistration.prototype.showNotification, 'showNotification');
      }

      // Camera, microphone, screen and location are refused by the server's Permissions-Policy.
      // When a site asks for one, the C02 shell offers to allow it on that site.
      const askShell = (what) => {
        try {
          if (W.top !== W) W.top.postMessage({ c02: 'permission', what }, ORIGIN);
        } catch {}
      };
      const asking = (obj, name, what) => {
        const real = obj && obj[name];
        if (typeof real !== 'function') return;
        const wrapped = {
          [name](...args) {
            askShell(typeof what === 'function' ? what(args[0]) : what);
            return real.apply(this, args);
          },
        }[name];
        NATIVE_NAMES.set(wrapped, name);
        define(obj, name, { writable: true, value: wrapped });
      };
      const media = (c) => (c && c.video ? (c.audio ? 'camera and microphone' : 'camera') : 'microphone');
      if (W.MediaDevices) {
        asking(W.MediaDevices.prototype, 'getUserMedia', media);
        asking(W.MediaDevices.prototype, 'getDisplayMedia', 'screen');
      }
      if (W.Geolocation) {
        asking(W.Geolocation.prototype, 'getCurrentPosition', 'location');
        asking(W.Geolocation.prototype, 'watchPosition', 'location');
      }
      if (W.Clipboard) {
        asking(W.Clipboard.prototype, 'read', 'clipboard');
        asking(W.Clipboard.prototype, 'readText', 'clipboard');
      }

      if (W.PushManager && W.PushManager.prototype.subscribe) {
        define(W.PushManager.prototype, 'subscribe', {
          writable: true,
          value: function subscribe() {
            return Promise.reject(new W.DOMException('Permission denied', 'NotAllowedError'));
          },
        });
        NATIVE_NAMES.set(W.PushManager.prototype.subscribe, 'subscribe');
      }
    }

    // document.cookie comes from the server-side jar (sync, like the real thing). With cookies
    // off the server only keeps a few settings cookies, so this stays nearly empty.
    if (!PRIV.cookies && W.Navigator) define(W.Navigator.prototype, 'cookieEnabled', { enumerable: true, get: () => false });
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
    // cookieSync false: cookies are off and this site keeps no settings cookies, so there is
    // nothing on the server to read or write. Each sync is a blocking request, so skip it.
    const COOKIE_SYNC = cfg.cookieSync !== false;
    let cookieCache = typeof cfg.cookie === 'string' && W === self ? cfg.cookie : null;
    let cookieAt = cookieCache === null ? 0 : Date.now();
    wrapAccessor(
      D,
      'cookie',
      function () {
        if (!COOKIE_SYNC) return '';
        if (Date.now() - cookieAt > 1000) {
          cookieCache = syncCookie('GET');
          cookieAt = Date.now();
        }
        return cookieCache;
      },
      function (v) {
        if (!COOKIE_SYNC) return;
        cookieCache = syncCookie('POST', String(v));
        cookieAt = Date.now();
      }
    );

    // The async Cookie Store API goes through the same virtual document.cookie. Left alone, it
    // would read and write the proxy's own cookies, which every proxied site shares.
    if (W.CookieStore) {
      const P = W.CookieStore.prototype;
      const list = () =>
        String(W.document.cookie || '')
          .split(/;\s*/)
          .filter(Boolean)
          .map((pair) => {
            const i = pair.indexOf('=');
            return { name: i < 0 ? '' : pair.slice(0, i), value: i < 0 ? pair : pair.slice(i + 1) };
          });
      const nameOf = (arg) => (typeof arg === 'string' ? arg : arg && arg.name);
      const attrs = (o) =>
        `; path=${o.path || '/'}` +
        (o.domain ? `; domain=${o.domain}` : '') +
        (o.sameSite ? `; samesite=${o.sameSite}` : '');
      const method = (name, fn) => define(P, name, { writable: true, value: fn });
      method('get', function (arg) {
        const n = nameOf(arg);
        return Promise.resolve(list().find((c) => n === undefined || c.name === n) || null);
      });
      method('getAll', function (arg) {
        const n = nameOf(arg);
        return Promise.resolve(list().filter((c) => n === undefined || c.name === n));
      });
      method('set', function (a, b) {
        const o = typeof a === 'string' ? { name: a, value: b } : a || {};
        const expires = o.expires == null ? '' : `; expires=${new Date(o.expires).toUTCString()}`;
        W.document.cookie = `${o.name}=${o.value ?? ''}${attrs(o)}${expires}`;
        return Promise.resolve();
      });
      method('delete', function (a) {
        const o = typeof a === 'string' ? { name: a } : a || {};
        W.document.cookie = `${o.name}=${attrs(o)}; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
        return Promise.resolve();
      });
    }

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
      `<script data-c02>self.__c02cfg=${JSON.stringify({ base, privacy: PRIV, security: SEC, cookieSync: COOKIE_SYNC_CFG }).replace(/</g, '\\u003c')}</script><script data-c02 src="/c02/rewrite.js"></script><script data-c02 src="/c02/client.js"></script>`;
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

    // window[0] and frames[] reach a child window without contentWindow, so frames get the
    // runtime the moment they join the document. Otherwise a fingerprinting script could
    // read the real values through a fresh iframe.
    const FRAMES = 'iframe,frame';
    const framesIn = (node) => {
      if (!node || (node.nodeType !== 1 && node.nodeType !== 11)) return [];
      const list = node.nodeType === 1 && node.matches(FRAMES) ? [node] : [];
      if (node.firstElementChild) for (const f of node.querySelectorAll(FRAMES)) list.push(f);
      return list;
    };
    const arm = (frames) => {
      for (const f of frames) if (f.isConnected) ensureChild(f.contentWindow);
    };
    const armAfter = (proto, name, pick) => {
      const native = proto && proto[name];
      if (typeof native !== 'function') return;
      proto[name] = function (...args) {
        const frames = pick(this, args).flatMap(framesIn);
        const r = native.apply(this, args);
        arm(frames);
        return r;
      };
    };
    const nodeArgs = (self, args) => args.filter((a) => a && typeof a === 'object');
    for (const name of ['appendChild', 'insertBefore', 'replaceChild']) armAfter(N, name, (self, args) => [args[0]]);
    for (const name of ['append', 'prepend', 'after', 'before', 'replaceWith']) {
      armAfter(W.Element.prototype, name, nodeArgs);
      if (W.DocumentFragment) armAfter(W.DocumentFragment.prototype, name, nodeArgs);
      if (W.Document) armAfter(W.Document.prototype, name, nodeArgs);
    }
    armAfter(W.Element.prototype, 'insertAdjacentElement', (self, args) => [args[1]]);
    // HTML strings: look for frames after the markup is parsed.
    const armHtml = (target) => arm(framesIn(target));
    for (const name of ['insertAdjacentHTML', 'setHTMLUnsafe']) {
      const native = W.Element.prototype[name];
      if (typeof native !== 'function') continue;
      W.Element.prototype[name] = function (...args) {
        const r = native.apply(this, args);
        armHtml(name === 'insertAdjacentHTML' && /^(before|after)/i.test(String(args[0])) ? this.parentNode : this);
        return r;
      };
    }
    wrapAccessor(E, 'innerHTML', null, function (v, set) {
      const r = set.call(this, v);
      armHtml(this);
      return r;
    });
    wrapAccessor(E, 'outerHTML', null, function (v, set) {
      const parent = this.parentNode;
      const r = set.call(this, v);
      armHtml(parent);
      return r;
    });
    if (W.ShadowRoot) {
      wrapAccessor(W.ShadowRoot.prototype, 'innerHTML', null, function (v, set) {
        const r = set.call(this, v);
        armHtml(this);
        return r;
      });
    }
    for (const name of ['write', 'writeln']) {
      const native = D[name];
      D[name] = function (...parts) {
        const r = native.apply(this, parts);
        armHtml(this.documentElement);
        return r;
      };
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
      // Forms a script submits to another site, in this window, ask like redirects do.
      const formLeaves = (form, go) => {
        const t = (getAttr.call(form, 'target') || '').toLowerCase();
        if (t && t !== '_self' && t !== '_top' && t !== '_parent') return false;
        return askBeforeLeaving(toTarget(form.action) || targetHref(), go);
      };
      const submit = W.HTMLFormElement.prototype.submit;
      W.HTMLFormElement.prototype.submit = function () {
        fixForm(this);
        if (formLeaves(this, () => submit.call(this))) return;
        return submit.call(this);
      };
      const requestSubmit = W.HTMLFormElement.prototype.requestSubmit;
      if (requestSubmit) {
        W.HTMLFormElement.prototype.requestSubmit = function (submitter) {
          fixForm(this);
          if (formLeaves(this, () => requestSubmit.call(this, submitter))) return;
          return requestSubmit.call(this, submitter);
        };
      }
    }

    // Meta refresh to another site, held back by the server (http-equiv="c02-refresh").
    if (IS_WINDOW && W.document) {
      W.document.addEventListener(
        'DOMContentLoaded',
        () => {
          const meta = W.document.querySelector('meta[http-equiv="c02-refresh"]');
          const m = meta && /^\s*(\d+(?:\.\d+)?)?\s*[;,]?\s*(?:url\s*=\s*)?['"]?([^'"]*)/i.exec(meta.getAttribute('content') || '');
          if (!m || !m[2]) return;
          W.setTimeout(() => navigate(toTarget(new URL(m[2], ORIGIN).href), true), (Number(m[1]) || 0) * 1000);
        },
        { once: true }
      );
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
