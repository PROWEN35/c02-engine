'use strict';
// C02 Shield: ad and tracker blocking with uBlock Origin's filter lists.
//
// Uses the Ghostery adblocker engine loaded with uBO's default list set (uBO filters,
// badware, privacy, quick fixes, unbreak, resource abuse, EasyList, EasyPrivacy, Peter
// Lowe's list) plus uBO's scriptlet resources. Network requests are blocked on the server;
// element-hiding CSS and scriptlets (how uBO removes YouTube ads) are injected into pages.
// The compiled engine is cached on disk and refreshed once a day.
//
// Needs the optional peer dependency @ghostery/adblocker (npm install @ghostery/adblocker).

const fs = require('node:fs');
const path = require('node:path');
const { FiltersEngine, Request } = require('@ghostery/adblocker');

const MAX_AGE = 24 * 60 * 60 * 1000;

const TYPES = {
  document: 'main_frame', iframe: 'sub_frame', frame: 'sub_frame', script: 'script', style: 'stylesheet',
  image: 'image', font: 'font', audio: 'media', video: 'media', track: 'media', object: 'object', embed: 'object',
  worker: 'script', sharedworker: 'script', manifest: 'other', report: 'ping', websocket: 'websocket',
};

class Shield {
  // options.cacheDir: where the compiled lists and settings live (default ./.cache/c02-shield).
  constructor(options = {}) {
    this.cacheDir = options.cacheDir || path.join(process.cwd(), '.cache', 'c02-shield');
    this.engineFile = path.join(this.cacheDir, 'shield-engine.bin');
    this.settingsFile = path.join(this.cacheDir, 'shield.json');
    this.engine = null;
    this.enabled = true;
    this.allowed = new Set(); // hostnames where blocking is off
    this.stats = new Map(); // page URL -> blocked count
    this.revision = 0; // bumps whenever lists or settings change (invalidates caches)
    this.loadSettings();
    this.ready = this.load().catch((err) => console.warn(`[shield] filter lists unavailable: ${err.message}`));
    setInterval(() => this.load(true).catch(() => {}), MAX_AGE).unref();
  }

  async load(forceRefresh = false) {
    let stale = null;
    try {
      const stat = fs.statSync(this.engineFile);
      const engine = FiltersEngine.deserialize(fs.readFileSync(this.engineFile));
      if (!forceRefresh && Date.now() - stat.mtimeMs < MAX_AGE) {
        this.engine = engine;
        return;
      }
      stale = engine;
    } catch {}
    try {
      const engine = await FiltersEngine.fromPrebuiltAdsAndTracking(fetch);
      fs.mkdirSync(this.cacheDir, { recursive: true });
      fs.writeFileSync(this.engineFile, engine.serialize());
      this.engine = engine;
      this.revision++;
      console.log('[shield] uBlock Origin filter lists loaded');
    } catch (err) {
      if (stale) this.engine = stale;
      else throw err;
    }
  }

  loadSettings() {
    try {
      const s = JSON.parse(fs.readFileSync(this.settingsFile, 'utf8'));
      this.enabled = s.enabled !== false;
      this.allowed = new Set(s.allowed || []);
    } catch {}
  }

  saveSettings() {
    this.revision++;
    fs.mkdirSync(this.cacheDir, { recursive: true });
    fs.writeFileSync(this.settingsFile, JSON.stringify({ enabled: this.enabled, allowed: [...this.allowed] }, null, 2));
  }

  activeFor(pageUrl) {
    if (!this.enabled || !this.engine) return false;
    try {
      return !this.allowed.has(new URL(pageUrl).hostname);
    } catch {
      return true;
    }
  }

  // Decides a network request. Returns null (allow), { blocked } or { redirect: { body, contentType } }.
  check(url, pageUrl, dest) {
    const type = TYPES[dest] || 'xmlhttprequest';
    if (type === 'main_frame') return null; // never block the page itself
    const page = pageUrl || url;
    if (!this.activeFor(page)) return null;
    const result = this.engine.match(Request.fromRawDetails({ url, sourceUrl: page, type }));
    if (!result.match && !result.redirect) return null;
    this.count(page);
    return result.redirect ? { redirect: result.redirect } : { blocked: true };
  }

  count(page) {
    const key = page.replace(/#.*$/, '');
    this.stats.set(key, (this.stats.get(key) || 0) + 1);
    if (this.stats.size > 500) this.stats.delete(this.stats.keys().next().value);
  }

  blockedOn(page) {
    return this.stats.get(String(page).replace(/#.*$/, '')) || 0;
  }

  // CSS and scriptlets to inject into an HTML page.
  cosmetics(pageUrl) {
    if (!this.activeFor(pageUrl)) return { styles: '', scripts: [] };
    const u = new URL(pageUrl);
    const domain = u.hostname.split('.').slice(-2).join('.');
    const { styles, scripts } = this.engine.getCosmeticsFilters({
      url: u.href,
      hostname: u.hostname,
      domain,
      getBaseRules: true,
      getInjectionRules: true,
      getExtendedRules: false,
      getRulesFromHostname: true,
      getRulesFromDOM: false,
    });
    return { styles: styles || '', scripts: scripts || [] };
  }

  state(page) {
    let host = '';
    try {
      host = new URL(page).hostname;
    } catch {}
    return {
      ready: Boolean(this.engine),
      enabled: this.enabled,
      host,
      siteEnabled: host ? !this.allowed.has(host) : true,
      blocked: page ? this.blockedOn(page) : 0,
    };
  }
}

module.exports = { Shield };
