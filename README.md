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

Returns:

- `handle(req, res)`: resolves to `true` if the engine answered the request, `false` if it
  belongs to your app.
- `attach(server)`: adds the WebSocket bridge. Other upgrade paths are left to you.
- `encode(url)`: real URL to proxy path. `decode(url)` goes the other way.
- `jar`, `shield`, `build`.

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
- Cookies live in memory only and are cleared when the process stops.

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
