# c02-engine

A web proxy engine for Node. Add it to any `http` server and whole websites run through
your server: links, scripts, cookies, storage, workers and WebSockets keep working.

It is the engine behind [C02](https://github.com/PROWEN35/c02), split out so other projects
can build on it.

- **Own rewriter.** HTML, CSS and JavaScript are rewritten on the server with a fast
  tokenizer (80-100 MB/s). It was checked against 406 real production bundles from sites like
  YouTube, Discord, Spotify and Roblox: every one still parsed after rewriting.
- **Page runtime.** A small script runs first in every proxied page. It virtualizes
  `location`, `top`, `parent`, `document.cookie`, `localStorage`, `sessionStorage` and
  IndexedDB, and routes `fetch`, XHR, WebSocket, workers, `window.open` and history through
  the proxy.
- **Service worker** that catches the few requests that slip past rewriting.
- **Server-side cookie jar** per site, with SameSite rules. HttpOnly cookies never reach
  page scripts.
- **Private by default.** No cookies, no caching and fingerprint protection, each with its
  own switch. See [Privacy](#privacy).
- **Secure by default.** HTTPS-only, no camera, microphone or location for proxied sites,
  tracking parameters removed from links, and a warning before files that can run programs.
  See [Security switches](#security-switches).
- **Extensions.** Your own userscripts (`.user.js`) and userstyles (CSS), injected into the
  sites they match. See [Extensions](#extensions).
- **WebSocket bridge.**
- **Optional ad blocking** with uBlock Origin's filter lists (network blocking, element
  hiding and scriptlets).
- **Safe defaults.** Blocks requests to private and local addresses, refuses cross-site
  requests, and can pin the Host header against DNS rebinding.
- No build step. Only one dependency (`ws`).

## Install

```sh
npm install github:PROWEN35/c02-engine
```

Needs Node 20 or newer.

## Quick start

```js
const http = require('node:http');
const { createEngine } = require('c02-engine');

const engine = createEngine({ hosts: ['localhost:8080', '127.0.0.1:8080'] });

const server = http.createServer(async (req, res) => {
  if (await engine.handle(req, res)) return; // proxy traffic
  // Everything else is your app.
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end(`<a href="${engine.encode('https://en.wikipedia.org/')}">Wikipedia through the proxy</a>`);
});

engine.attach(server); // WebSocket bridge
server.listen(8080, '127.0.0.1');
```

Open http://localhost:8080 and click the link.

Your own pages can load the rewriter and register the service worker:

```html
<script src="/c02/rewrite.js"></script>
<script>
  C02.origin = location.origin;
  navigator.serviceWorker.register('/c02/sw.js', { scope: '/~/' });
  // C02.encode('https://example.com/') -> '/~/https/example.com/'
</script>
```

## URL scheme

| Path | Meaning |
| --- | --- |
| `/~/https/example.com/a?b` | `https://example.com/a?b` |
| `/~w/...`, `/~mw/...` | the same URL loaded as a classic or module worker |
| `/c02/rewrite.js`, `/c02/client.js`, `/c02/sw.js` | rewriter, page runtime, service worker |
| `/c02/cookie` | `document.cookie` for proxied pages |
| `/c02/privacy` | privacy switches (`GET` reads, `POST` changes) |
| `/c02/security` | security switches (`GET` reads, `POST` changes) |
| `/c02/allow` | the "Continue over HTTP" and "Download anyway" buttons |
| `/c02/extensions` | extensions (`GET` reads, `POST` replaces the list) |
| `/c02/clear` | Clear site data (`POST`) |
| `/c02/cfg.js` | settings for proxied workers |
| `/c02/ws` | WebSocket bridge |
| `/c02/shield` | ad blocker state (only with a Shield) |

These prefixes are fixed. Keep `/~` and `/c02/` free in your app.

## API

### `createEngine(options?)`

| Option | Default | |
| --- | --- | --- |
| `hosts` | any | Host headers to accept, e.g. `['localhost:8080']`. Set it whenever you listen on loopback, so other websites can't reach the proxy through DNS rebinding. |
| `allowPrivate` | `false` | Allow targets on this machine or the local network. Applies to the whole process. |
| `trustProxy` | `false` | Use `X-Forwarded-Proto` and `X-Forwarded-Host` (behind nginx, Caddy and so on). |
| `shield` | none | An ad blocker from `c02-engine/shield`. |
| `jar` | new | A `CookieJar` to share between engines. |
| `debug` | `false` | Log failed and blocked requests (also `C02_DEBUG=1`). |
| `privacy` | all private | `{ fingerprint, cookies, cache }`, see [Privacy](#privacy). |
| `security` | all on | `{ httpsOnly, permissions, cleanLinks, downloads, redirects }`, see [Security switches](#security-switches). |
| `extensionsFile` | none | Where extensions are kept between runs (JSON). Without it they last until the process stops. |
| `rewriteMemory` | `32` | MB of rewritten scripts and styles to remember, so big bundles aren't rewritten on every page load. Sites are still fetched every time. Kept per site, so one site can't time another's. `0` turns it off. |

Returns:

- `handle(req, res)`: resolves to `true` if the engine answered the request, `false` if it
  belongs to your app.
- `attach(server)`: adds the WebSocket bridge. Other upgrade paths are left to you.
- `encode(url)`: real URL to proxy path. `decode(url)` goes the other way.
- `privacy`: the current privacy switches. `setPrivacy(changes)` changes them.
- `security`: the current security switches. `setSecurity(changes)` changes them.
- `extensions`: the current extensions. `setExtensions(list)` replaces them.
- `clearSiteData()`: forgets what sites left on the server: cookies (including the settings
  cookies kept with cookies off) and remembered rewrites. `POST /c02/clear` does the same and
  answers with `Clear-Site-Data: "cache"` so the browser drops its HTTP cache too. Sites'
  `localStorage`, `sessionStorage` and IndexedDB live in the browser under `c02:<site>:` keys
  and database names; clear those from your page.
- `jar`, `shield`, `build`.

### Privacy

Three switches. All start private:

| Switch | Default | When private |
| --- | --- | --- |
| `fingerprint` | `true` | Proxied pages see common, generic values instead of yours. |
| `cookies` | `false` | Sites can't set or read cookies. You stay signed out everywhere. |
| `cache` | `false` | Responses carry `Cache-Control: no-store`, with no ETag or Last-Modified. |

Change them in code with `engine.setPrivacy({ cookies: true })`, or from your page:

```js
await fetch('/c02/privacy', { method: 'POST', body: JSON.stringify({ cookies: true }) });
```

Pages carry the settings they loaded with, so reload open pages after a change. Turning
cookies off forgets every cookie.

**Fingerprint protection** covers the page, its frames and its workers:

- Request headers: client hints are removed and `Accept-Language` is `en-US`.
- Navigator and screen: 4 cores, 8 GB, English, a 1920x1080 or larger screen, no battery,
  generic network info and client hints.
- Graphics: canvas, WebGL and audio readouts get faint noise. WebGL and WebGPU report an
  Intel UHD 620. The noise stays the same on one site while the server runs and differs
  between sites, so a site can't link you to another site by it.
- Fonts: `queryLocalFonts()` finds none, `FontFace` only loads common fonts, and text
  measurements are shifted very slightly per site.
- Speech voices, keyboard layout, media device IDs and memory size are hidden.
- Patched functions still look native to scripts, so the protection itself is hard to detect.

Your time zone and IP address are not hidden.

**With cookies off**, a few cookies that only hold display settings are still kept, such as
the theme part of YouTube's `PREF`. Without it YouTube reloads forever. They never hold
an ID.

### Security switches

All on by default:

| Switch | What it does |
| --- | --- |
| `httpsOnly` | Opens `http://` sites over `https://`. If a site has no secure version, a page explains the risk and offers "Continue over HTTP" for that site. Local names, IP addresses and addresses with a port are left alone. |
| `permissions` | Proxied sites can't use the camera, microphone, location, notifications, screen capture, USB, Bluetooth, payments and similar. Every proxied site shares one browser origin, so a permission given to one would go to all of them. List hosts in `permissionSites` (e.g. `['meet.google.com']`) to allow just those. |
| `cleanLinks` | Removes tracking parameters (`utm_*`, `fbclid`, `gclid`, `msclkid`, YouTube's `si` and others) from addresses you open. |
| `downloads` | Stops downloads that can run programs or install software with a warning page that names the file and its type, and a "Download anyway" button. Covers Windows (`.exe`, `.msi`, `.msix`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.scr`, `.com` and more), macOS (`.dmg`, `.pkg`, `.app`, `.command`), Linux (`.deb`, `.rpm`, `.AppImage`, `.sh`, `.run`, `.bin`), ChromeOS and Android (`.crx`, `.apk`, `.jar`), and disk images (`.iso`, `.img`). The name comes from `Content-Disposition` when there is one, else the URL path; with neither, the MIME type decides. |
| `redirects` | Asks before a page sends you to another site on its own, without a click: script redirects, script-submitted forms, and `<meta refresh>` or `Refresh` headers. Inside your own shell the runtime posts `{ c02: 'redirect', id, url }` to the top window; reply `{ c02: 'redirect-go', id }` to the page to continue. A full-window page uses `confirm()`. |

```js
await fetch('/c02/security', { method: 'POST', body: JSON.stringify({ downloads: false }) });
```

When a blocked page asks for camera, microphone, screen, location, notifications or the clipboard, the runtime posts
`{ c02: 'permission', what }` to the top window. Your page can listen for it and offer to add
the site to `permissionSites`. Take the host from `event.source`, not from the message.

Always on:

- `/c02/privacy`, `/c02/security` and `/c02/shield` only take requests from your own pages,
  not from proxied ones. A site that got past the runtime still can't turn your protections off.
  Send these requests from a page outside `/~`, with a Referer (browsers send one by default).
- Proxied pages send `Referrer-Policy: same-origin`, so links never leak which page you were on.
- A page Shield blocks shows why, instead of an empty frame.

### Extensions

Extensions are userscripts and userstyles that run inside the proxied pages they match, like
Tampermonkey or Stylus would. Chrome extensions (`.crx`) are not supported.

```js
engine.setExtensions([
  { id: 'big-text', name: 'Bigger text', match: ['*://*.wikipedia.org/*'], css: 'body { font-size: 18px !important; }' },
  { id: 'hello', js: '// ==UserScript==
// @name Hello
// @match *://example.com/*
// ==/UserScript==
console.log(location.href);' },
]);
```

| Field | |
| --- | --- |
| `id` | `a-z`, `0-9` and `-`. One is made up if missing. |
| `js`, `css` | The code, up to 512 KB each. |
| `match`, `exclude` | Patterns: match patterns (`*://*.example.com/*`), globs (`https://example.com/*`), or `*` for every site. Regular expressions are not accepted, so no pattern can make the server hang. |
| `runAt` | `document-start`, `document-end` (default) or `document-idle`. |
| `noframes` | `true` to skip frames inside pages. |
| `enabled` | `false` keeps it installed but off. |
| `name`, `description`, `version`, `author`, `source`, `url` | Shown to people; not used by the engine. |

A userscript header (`// ==UserScript==` with `@name`, `@match`, `@include`, `@exclude`,
`@run-at`, `@noframes`) fills in fields you leave out. Code is injected right after the page
runtime, each extension in its own function with its errors kept to itself. It goes through
the rewriter, so `location` is the real site's. Of the `GM_*` APIs only `GM_addStyle` and
`GM_info` exist. At most 50 extensions and 4 MB of code in all.

Extensions can read and change everything on the sites they match, including what people
type. `/c02/extensions` only takes requests from your own pages, like the other settings, so a
proxied site can't add one.

### Rewriter

The rewriter works on its own, in Node and in browsers:

```js
const { rewriteHTML, rewriteCSS, rewriteJS, rewriteUrl } = require('c02-engine');

rewriteJS('top.location.href = "/x"');
// '__c02$top.__c02$location.href = "/x"'
rewriteUrl('/img.png', 'https://site.test/page');
// '/~/https/site.test/img.png'
```

### Ad blocking

```sh
npm install @ghostery/adblocker
```

```js
const { Shield } = require('c02-engine/shield');
const engine = createEngine({ shield: new Shield({ cacheDir: '.cache' }) });
```

The filter lists (uBlock Origin, EasyList, EasyPrivacy, Peter Lowe's) download on first run
and are cached in `cacheDir` for a day. `GET`/`POST /c02/shield?page=<url>` reads and
changes the settings (`{"enabled": false}` or `{"siteEnabled": false}`).

## Security

- Keep the server on `127.0.0.1` unless you mean to share it. Anyone who can reach it can
  browse through your connection, and the cookie jar holds the sessions of every site used
  through it.
- Private and local addresses are blocked. A page can't use the proxy to reach your router
  or local services.
- Requests started by other websites are refused (`Sec-Fetch-Site`). So are WebSocket
  upgrades from other origins.
- Cookies are off by default. When on, they live in memory only and are cleared when the
  process stops.

## Known limits

- Chromium crashes YouTube's watch page inside any iframe, with or without a proxy. Open
  watch pages in a top-level tab. (C02 does this automatically.)
- Sites with strong bot checks (Google Search, Amazon, some news sites) may show a
  challenge page.
- Sign-in flows that check the real origin (passkeys, some OAuth pop-ups) may not work.
- The JavaScript rewriter is a tokenizer, not a full parser. Rare syntax can trip it.
  Please open an issue with the script URL if you find one.

## Use it responsibly

You are responsible for how you use and host this software. Follow the terms of the sites
you visit and the rules of the network you're on.

## Credits

- **Created by [PROWEN35](https://github.com/PROWEN35).**
- **With help from Claude**, Anthropic's AI model, working in Claude Code. Claude wrote much
  of the code under PROWEN35's direction.
- Ad blocking uses [@ghostery/adblocker](https://github.com/ghostery/adblocker) (MPL-2.0)
  with the [uBlock Origin](https://github.com/gorhill/uBlock) and
  [EasyList](https://easylist.to) filter lists.
- WebSockets via [ws](https://github.com/websockets/ws) (MIT).

## License

[MIT](LICENSE)
