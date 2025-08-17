// QRGuard+ Service Worker — pre-cache for offline use
const CACHE_VERSION = 'qrguard-plus-v1.0.0';
const CACHE_ASSETS = [
  './',
  './index.html',
  './style.css',
  './script.js',
  './sw.js',
  './lib/qr-scanner.min.js',
  './lib/qr-scanner-worker.min.js',
  './samples/generate.html',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION).then(cache => cache.addAll(CACHE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.map(k => (k !== CACHE_VERSION) && caches.delete(k)));
  })());
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  event.respondWith(
    caches.match(req).then(cached => cached || fetch(req).catch(() => cached))
  );
});
