const CACHE_NAME = 'text-chat-pwa-v5';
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

function lookupRoomIdByHash(roomHash) {
  if (!roomHash) return Promise.resolve("");
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open("TEXT_CHAT_E2EE_DB", 3);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("keys")) db.createObjectStore("keys");
        if (!db.objectStoreNames.contains("rooms")) db.createObjectStore("rooms");
        if (!db.objectStoreNames.contains("push_map")) db.createObjectStore("push_map");
      };
      req.onsuccess = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("push_map")) {
          db.close();
          return resolve("");
        }
        const tx = db.transaction("push_map", "readonly");
        const getReq = tx.objectStore("push_map").get(roomHash);
        getReq.onsuccess = () => {
          const val = getReq.result || "";
          db.close();
          resolve(val);
        };
        getReq.onerror = () => {
          db.close();
          resolve("");
        };
      };
      req.onerror = () => resolve("");
    } catch (_) {
      resolve("");
    }
  });
}

self.addEventListener("push", (event) => {
  event.waitUntil((async () => {
    const winClients = await clients.matchAll({ type: "window", includeUncontrolled: true });
    if (winClients.some((c) => c.focused)) return;

    let roomHash = "", mentioned = false;
    try {
      if (event.data) {
        const d = event.data.json();
        roomHash = d.roomHash || "";
        mentioned = !!d.mentioned;
      }
    } catch (_) {}

    const rid = await lookupRoomIdByHash(roomHash);
    const prefix = mentioned ? "[MENTIONED] " : "";
    const title = rid ? `${prefix}TEXT_CHAT // CHANNEL #${rid}` : `${prefix}TEXT_CHAT // NEW PAYLOAD`;
    const body = mentioned
      ? (rid ? `YOU WERE TAGGED IN #${rid} (TAP TO VIEW)` : "YOU WERE TAGGED IN A CHANNEL")
      : (rid ? `INCOMING ENCRYPTED MESSAGE IN #${rid}` : "ENCRYPTED MESSAGE RECEIVED");

    await self.registration.showNotification(title, {
      body,
      icon: "./icons/icon-192.png",
      badge: "./icons/icon-192.png",
      tag: rid ? `td_${rid}` : (roomHash ? `td_${roomHash.slice(0, 12)}` : "td_bg_push"),
      data: { rid },
      renotify: true
    });
  })());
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
