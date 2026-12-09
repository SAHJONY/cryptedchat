// Sealed-message alerts (Web Push) verification for CryptedChat.
// Runs a FAKE push service on 127.0.0.1 (the vault accepts http endpoints
// for localhost only, precisely so this can be tested end-to-end) and a
// fake user-agent key pair. Asserts the full contract:
//   - no push before opt-in; subscription is stored on subscribe;
//   - a peer message triggers exactly one push to the OTHER participant;
//   - the VAPID JWT verifies against the server's public key, aud = the
//     push-service origin;
//   - the aes128gcm body decrypts (RFC 8291, independently implemented
//     here with node:crypto) to the CONSTANT zero-content payload —
//   - the raw wire bytes contain no sender handle, no recipient handle,
//     no conversation id, no message content;
//   - unsubscribe deletes the subscription (removed=1) and pushes stop;
//   - non-https (non-localhost) endpoints are refused.
// Usage: node test/push.js <baseURL> <tag>
const http = require("http");
const crypto = require("crypto");
require("../public/crypto.js");
const VC = globalThis.VaultCrypto;
const base = process.argv[2];
const tag = (process.argv[3] || "pu" + Date.now().toString(36)).toLowerCase();
const A = "@pa-" + tag, B = "@pb-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b64url = (buf) => Buffer.from(buf).toString("base64url");

async function api(path, method, body, expectErr) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!expectErr && !r.ok) throw new Error(path + " -> " + r.status + " " + (d.error || ""));
  return { status: r.status, d };
}

async function getToken(cid, handle) {
  const t = await api("/api/conversations/token", "POST", { conversationId: cid, participant: handle });
  if (!t.d.postingToken) throw new Error("no posting token for " + handle);
  return t.d.postingToken;
}
async function postMsg(cid, handle, ciphertext, iv, expectErr) {
  const tok = await getToken(cid, handle);
  return api("/api/messages", "POST", { conversationId: cid, token: tok, ciphertext, iv }, expectErr);
}
async function makeIdentity(handle) {
  const keys = await VC.generateIdentityKeys();
  const fp = await VC.fingerprintOf(keys.pub);
  await api("/api/identities", "POST", { handle, fingerprint: fp, publicKey: keys.pub });
  return { handle, fp, pub: keys.pub, priv: keys.priv };
}

/* ---- fake user agent (browser push keys) ---- */
const ua = crypto.createECDH("prime256v1");
ua.generateKeys();
const uaPub = ua.getPublicKey(null, "uncompressed");       // 65 bytes
const uaAuth = crypto.randomBytes(16);
const uaKeys = { p256dh: b64url(uaPub), auth: b64url(uaAuth) };

/* ---- fake push service ---- */
const captured = [];
const pushSrv = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => { captured.push({ headers: req.headers, body: Buffer.concat(chunks), url: req.url }); res.writeHead(201); res.end(); });
});

function decryptPush(body) {
  const salt = body.subarray(0, 16);
  const idlen = body[20];
  const asPub = body.subarray(21, 21 + idlen);
  const ct = body.subarray(21 + idlen);
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(ua.getPrivateKey());
  const secret = ecdh.computeSecret(asPub);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", secret, uaAuth,
    Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPub, asPub]), 32));
  const cek = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16));
  const nonce = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12));
  const dec = crypto.createDecipheriv("aes-128-gcm", cek, nonce);
  dec.setAuthTag(ct.subarray(ct.length - 16));
  const rec = Buffer.concat([dec.update(ct.subarray(0, ct.length - 16)), dec.final()]);
  // record = payload || 0x02 || zero padding — strip to the delimiter
  let end = rec.length;
  while (end > 0 && rec[end - 1] === 0) end--;
  if (end > 0 && rec[end - 1] === 2) end--;
  return rec.subarray(0, end).toString("utf8");
}

(async () => {
  await new Promise((r) => pushSrv.listen(0, "127.0.0.1", r));
  const pushOrigin = "http://127.0.0.1:" + pushSrv.address().port;
  const endpoint = pushOrigin + "/push/sub-1";
  try {
    const a = await makeIdentity(A), b = await makeIdentity(B);
    const conv = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
    const cid = conv.d.id;
    const keyA = await VC.sharedKey(a.priv, b.pub);

    const vapid = await api("/api/push/vapid", "GET");
    check("VAPID endpoint reports push enabled with a P-256 public key",
      vapid.d.enabled === true && Buffer.from(vapid.d.publicKey, "base64url").length === 65);

    const marker = "PUSH-MARKER-" + tag;
    async function sendFrom(from, key) {
      const sealed = await VC.encryptText(key, marker);
      return postMsg(cid, from, sealed.ciphertext, sealed.iv);
    }

    await sendFrom(A, keyA);
    await sleep(900);
    check("no push before opt-in (subscription is the only trigger)", captured.length === 0);

    const sub = await api("/api/push/subscribe", "POST", { handle: B, subscription: { endpoint, keys: uaKeys } });
    check("opt-in stores the subscription", sub.status === 201 && sub.d.alerts === "on");

    await sendFrom(A, keyA);
    for (let i = 0; i < 50 && captured.length < 1; i++) await sleep(100);
    check("a peer message pushes exactly once to the other participant", captured.length === 1, "captured=" + captured.length);

    if (captured.length >= 1) {
      const cap = captured[0];
      check("push uses aes128gcm content encoding", (cap.headers["content-encoding"] || "") === "aes128gcm");
      const authz = cap.headers["authorization"] || "";
      const m = authz.match(/^vapid t=([^,]+), k=(\S+)$/);
      check("VAPID Authorization header present, k = server public key", !!m && m[2] === vapid.d.publicKey);
      if (m) {
        const [h, p, s] = m[1].split(".");
        const claims = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
        check("JWT aud = push-service origin, exp in future, sub set",
          claims.aud === pushOrigin && claims.exp > Date.now() / 1000 && !!claims.sub);
        const pt = Buffer.from(vapid.d.publicKey, "base64url");
        const jwk = { kty: "EC", crv: "P-256", x: b64url(pt.subarray(1, 33)), y: b64url(pt.subarray(33, 65)) };
        const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
        const okSig = crypto.verify("sha256", Buffer.from(h + "." + p),
          { key: pubKey, dsaEncoding: "ieee-p1363" }, Buffer.from(s, "base64url"));
        check("VAPID JWT signature verifies", okSig);
      }
      const wire = cap.body.toString("latin1");
      check("wire bytes carry no sender, no recipient, no conversation id, no content",
        !wire.includes(A) && !wire.includes(B) && !wire.includes(cid) && !wire.includes(marker));
      const plain = decryptPush(cap.body);
      const payload = JSON.parse(plain);
      check("decrypted payload is the constant zero-content object",
        payload.v === 1 && payload.kind === "sealed" && Object.keys(payload).length === 2, plain);
    }

    const bad = await api("/api/push/subscribe", "POST",
      { handle: B, subscription: { endpoint: "http://push.example.com/x", keys: uaKeys } }, true);
    check("non-https (non-localhost) endpoint refused", bad.status === 400);

    const un = await api("/api/push/unsubscribe", "POST", { handle: B, endpoint });
    check("unsubscribe deletes the stored subscription", un.status === 200 && un.d.removed === 1);
    const un2 = await api("/api/push/unsubscribe", "POST", { handle: B, endpoint });
    check("second unsubscribe removes nothing (row is really gone)", un2.d.removed === 0);
    await sendFrom(A, keyA);
    await sleep(900);
    check("no push after unsubscribe", captured.length === 1);
  } finally {
    pushSrv.close();
  }
  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.message); process.exit(2); });
