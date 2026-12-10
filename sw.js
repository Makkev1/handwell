// Offline: bewaart alleen de app-bestanden zelf. Er gaat niets naar buiten.
const CACHE = "handwell-v9";
const BESTANDEN = ["./", "index.html", "stijl.css", "app.js", "woorden.js", "sjablonen.js", "manifest.json", "icoon.svg"];
self.addEventListener("install", ev => ev.waitUntil(caches.open(CACHE).then(c => c.addAll(BESTANDEN)).then(() => self.skipWaiting())));
self.addEventListener("activate", ev => ev.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", ev => {
  if (ev.request.method !== "GET" || new URL(ev.request.url).origin !== location.origin) return;
  ev.respondWith(fetch(ev.request).then(r => { const k = r.clone(); caches.open(CACHE).then(c => c.put(ev.request, k)); return r; }).catch(() => caches.match(ev.request)));
});
