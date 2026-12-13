const b64uToU8 = (s) => {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob((s + pad).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
};
const u8ToB64u = (u8) =>
  btoa(String.fromCharCode(...u8)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const concatU8 = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((a, b) => a + b.length, 0));
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
};

async function makeVapidJwt(audience, subject, pubKeyB64u, privKeyB64u) {
  const pubBytes = b64uToU8(pubKeyB64u);
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: u8ToB64u(pubBytes.slice(1, 33)), y: u8ToB64u(pubBytes.slice(33, 65)), d: privKeyB64u },
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]
  );
  const enc = new TextEncoder();
  const header = u8ToB64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payload = u8ToB64u(enc.encode(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 43200, sub: subject })));
  const unsigned = `${header}.${payload}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(unsigned)));
  return `${unsigned}.${u8ToB64u(sig)}`;
}

async function encryptWebPushPayload(sub, payloadText) {
  const enc = new TextEncoder();
  const uaPubBytes = b64uToU8(sub.keys.p256dh);
  const authSecret = b64uToU8(sub.keys.auth);
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const asKeyPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPubBytes = new Uint8Array(await crypto.subtle.exportKey("raw", asKeyPair.publicKey));
  const uaPubKey = await crypto.subtle.importKey("raw", uaPubBytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaPubKey }, asKeyPair.privateKey, 256));

  const ikmHkdf = await crypto.subtle.importKey("raw", ecdhSecret, "HKDF", false, ["deriveBits"]);
  const prkKey = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: authSecret, info: concatU8(enc.encode("WebPush: info\0"), uaPubBytes, asPubBytes) },
    ikmHkdf, 256
  );

  const cekHkdf = await crypto.subtle.importKey("raw", prkKey, "HKDF", false, ["deriveBits"]);
  const cekBits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode("Content-Encoding: aes128gcm\0") }, cekHkdf, 128);
  const nonceBits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode("Content-Encoding: nonce\0") }, cekHkdf, 96);

  const aesKey = await crypto.subtle.importKey("raw", cekBits, "AES-GCM", false, ["encrypt"]);
  const paddedPlain = concatU8(enc.encode(payloadText), new Uint8Array([2]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonceBits }, aesKey, paddedPlain));

  const rs = new Uint8Array([0, 0, 16, 0]);
  const idlen = new Uint8Array([asPubBytes.length]);
  return concatU8(salt, rs, idlen, asPubBytes, ciphertext);
}

async function sendEncryptedWebPush(sub, payloadText, env) {
  const url = new URL(sub.endpoint);
  const subject = env.VAPID_SUBJECT || "mailto:admin@example.com";
  const jwt = await makeVapidJwt(url.origin, subject, env.VAPID_PUBLIC_KEY, env.VAPID_PRIVATE_KEY);
  const bodyBytes = await encryptWebPushPayload(sub, payloadText);
  return fetch(sub.endpoint, {
    method: "POST",
    headers: {
      Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: "86400",
      Urgency: "high"
    },
    body: bodyBytes
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const isAllowed = origin.endsWith(".github.io");
    const cors = {
      "Access-Control-Allow-Origin": isAllowed ? origin : "https://github.io",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    };
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    if (request.method !== "POST" || !isAllowed) return new Response("Forbidden", { status: 403, headers: cors });

    let body;
    try { body = await request.json(); } catch (_) { return new Response("Bad JSON", { status: 400, headers: cors }); }

    const roomHash = String(body.roomHash || "").replace(/[^a-f0-9]/gi, "").slice(0, 64);
    if (roomHash.length < 32) return new Response("Invalid RoomHash", { status: 400, headers: cors });

    const { pathname } = new URL(request.url);

    if (pathname === "/sub" && body.subscription?.endpoint && body.subscription?.keys) {
      const mentionHash = String(body.mentionHash || "").replace(/[^a-f0-9]/gi, "").slice(0, 64);
      const list = JSON.parse((await env.SUBS.get(roomHash)) || "[]");
      const next = list.filter((s) => s.endpoint !== body.subscription.endpoint);
      next.push({ endpoint: body.subscription.endpoint, keys: body.subscription.keys, mentionHash });
      await env.SUBS.put(roomHash, JSON.stringify(next.slice(-25)), { expirationTtl: 2592000 });
      return new Response(JSON.stringify({ ok: true }), { headers: { ...cors, "Content-Type": "application/json" } });
    }

    if (pathname === "/notify") {
      const rid = String(body.rid || "").replace(/\D/g, "").slice(0, 18);
      const mentionAll = !!body.mentionAll;
      const mHashes = new Set(Array.isArray(body.mentionHashes) ? body.mentionHashes.map((h) => String(h).slice(0, 64)) : []);
      const list = JSON.parse((await env.SUBS.get(roomHash)) || "[]");
      const targets = list.filter((s) => s.endpoint !== body.senderEndpoint && s.keys);
      const valid = [];
      const results = [];
      await Promise.all(
        targets.map(async (t) => {
          const isMentioned = mentionAll || (t.mentionHash && mHashes.has(t.mentionHash));
          const payloadText = JSON.stringify({ rid, mentioned: !!isMentioned });
          const res = await sendEncryptedWebPush(t, payloadText, env);
          const errTxt = res.ok ? "" : await res.text().catch(() => "");
          results.push({ status: res.status, ok: res.ok, err: errTxt.slice(0, 120) });
          if (res.status !== 404 && res.status !== 410) valid.push(t);
        })
      );
      if (valid.length !== targets.length) {
        const selfSub = list.find((s) => s.endpoint === body.senderEndpoint);
        if (selfSub) valid.push(selfSub);
        await env.SUBS.put(roomHash, JSON.stringify(valid), { expirationTtl: 2592000 });
      }
      return new Response(JSON.stringify({ sent: targets.length, results }), { headers: { ...cors, "Content-Type": "application/json" } });
    }

    return new Response("Not Found", { status: 404, headers: cors });
  }
};
