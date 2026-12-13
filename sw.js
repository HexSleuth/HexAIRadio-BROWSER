/* ---------------------------------------------------------
 * HexAIRadio-BROWSER — Service Worker
 * Strategy: app-shell precache + stale-while-revalidate
 * --------------------------------------------------------- */
'use strict';

const CACHE = "hex-store-v1";
const SCOPE = "https://hexsleuth.github.io/HexAIRadio-BROWSER/";
const CORE = [
  "https://hexsleuth.github.io/HexAIRadio-BROWSER/"
];
const OFFLINE_HTML = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Offline · HexAIRadio-BROWSER</title><style>html,body{height:100%;margin:0;font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;display:grid;place-items:center;background:#0f1220;color:#e8ecf8;text-align:center;padding:24px}.wrap{max-width:380px}.ico{width:74px;height:74px;border-radius:20px;margin:0 auto 20px;display:grid;place-items:center;background:#ff0000;font-size:32px}h1{font-size:1.35rem;margin:0 0 10px;letter-spacing:-.02em}p{margin:0 0 22px;font-size:.92rem;opacity:.7;line-height:1.6}button{padding:.75rem 1.5rem;border-radius:999px;border:0;cursor:pointer;background:#ff0000;color:#fff;font-weight:700;font-size:.9rem}</style></head><body><div class=\"wrap\"><div class=\"ico\">🛍️</div><h1>You are offline</h1><p>HexAIRadio-BROWSER needs a connection for this page. Previously visited pages are still available from the cache.</p><button onclick=\"location.reload()\">Try again</button></div></body></html>";

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await Promise.all(CORE.map(async (url) => {
      try { await cache.add(new Request(url, { cache: 'reload' })); } catch (e) {}
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type === 'SKIP_WAITING') self.skipWaiting();
  if (data.type === 'PING' && event.source) {
    event.source.postMessage({ type: 'PONG', cache: CACHE });
  }
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return;

  if (req.mode === 'navigate') {
    event.respondWith((async () => {
      try {
        const fresh = await fetch(req);
        const cache = await caches.open(CACHE);
        cache.put(req, fresh.clone());
        return fresh;
      } catch (e) {
        const cache = await caches.open(CACHE);
        const cached = await cache.match(req);
        if (cached) return cached;
        const shell = await cache.match(SCOPE);
        if (shell) return shell;
        return new Response(OFFLINE_HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      }
    })());
    return;
  }

  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const cached = await cache.match(req);
    if (cached) {
      fetch(req).then((res) => { if (res && res.ok) cache.put(req, res.clone()); }).catch(() => {});
      return cached;
    }
    try {
      const res = await fetch(req);
      if (res && res.ok) cache.put(req, res.clone());
      return res;
    } catch (e) {
      return new Response('', { status: 504, statusText: 'Offline' });
    }
  })());
});

self.addEventListener('push', (event) => {
  let payload = { title: "HexAIRadio-BROWSER", body: "New offers are waiting for you!" };
  try { if (event.data) payload = Object.assign(payload, event.data.json()); }
  catch (e) { if (event.data) payload.body = event.data.text(); }
  event.waitUntil(self.registration.showNotification(payload.title, {
    body: payload.body,
    icon: payload.icon,
    badge: payload.badge,
    vibrate: [90, 40, 90],
    data: { url: payload.url || SCOPE }
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || SCOPE;
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of all) {
      if (client.url.indexOf(SCOPE) === 0 && "focus" in client) return client.focus();
    }
    return self.clients.openWindow(target);
  })());
});
