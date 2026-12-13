const CACHE_NAME = 'text-chat-pwa-v1';
const CORE_ASSETS = [
  './',
  './index.html',
  './manifest.json',
  './icons/icon-192.png',
  './icons/icon-512.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== location.origin) return;

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        const clone = res.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});

self.addEventListener("push", (event) => {
  let rid = "", mentioned = false;
  try {
    if (event.data) {
      const d = event.data.json();
      rid = d.rid || "";
      mentioned = !!d.mentioned;
    }
  } catch (_) {}

  const prefix = mentioned ? "[MENTIONED] " : "";
  const title = rid ? `${prefix}TEXT_CHAT // CHANNEL #${rid}` : `${prefix}TEXT_CHAT // NEW PAYLOAD`;
  const body = mentioned
    ? (rid ? `YOU WERE TAGGED IN #${rid} (TAP TO VIEW)` : "YOU WERE TAGGED IN A CHANNEL")
    : (rid ? `INCOMING ENCRYPTED MESSAGE IN #${rid}` : "ENCRYPTED MESSAGE RECEIVED");

  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      icon: "./icons/icon-192.png",
      badge: "./icons/icon-192.png",
      tag: rid ? `td_${rid}` : "td_bg_push",
      data: { rid },
      renotify: true
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const rid = event.notification.data?.rid || "";
  const targetUrl = rid ? `./index.html#room=${rid}` : "./index.html";

  event.waitUntil(
    clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if ("focus" in client) {
          if (rid && "navigate" in client) client.navigate(targetUrl);
          return client.focus();
        }
      }
      if (clients.openWindow) return clients.openWindow(targetUrl);
    })
  );
});
