// Sealed voice notes verification for CryptedChat.
// A voice note is a typed envelope inside the encrypted payload:
//   "CCVOICE1\n" + JSON {t:"voice", v:1, mime, dur, data(base64 audio)}
// sealed through the SAME paths as a text. This suite proves, against a
// running server:
//   - legacy channel: envelope round-trips, audio bytes byte-identical;
//   - ratchet (hybrid) channel: same, through the V2. wire format;
//   - the server stores only opaque ciphertext (no marker, no base64 of
//     the audio visible — it is inside the ciphertext);
//   - the server ciphertext cap: > 1,000,000 chars refused (400), exactly
//     1,000,000 accepted;
//   - static client wiring: mic button, MediaRecorder, envelope prefix,
//     service worker file served.
// Usage: node test/voice.js <baseURL> <tag>
const crypto = require("crypto");
require("../public/crypto.js");
require("../public/ratchet.js");
const VC = globalThis.VaultCrypto, VR = globalThis.VaultRatchet;
const base = process.argv[2];
const tag = (process.argv[3] || "vo" + Date.now().toString(36)).toLowerCase();
const A = "@va-" + tag, B = "@vb-" + tag;
const VOICE_PREFIX = "CCVOICE1\n";
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const u8b64 = (u) => Buffer.from(u).toString("base64");
const b64u8 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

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

function voiceEnvelope(audio, mime, dur) {
  return VOICE_PREFIX + JSON.stringify({ t: "voice", v: 1, mime, dur, data: audio.toString("base64") });
}
function parseVoice(pt) {
  if (typeof pt !== "string" || pt.indexOf(VOICE_PREFIX) !== 0) return null;
  const o = JSON.parse(pt.slice(VOICE_PREFIX.length));
  return o && o.t === "voice" ? o : null;
}
// deterministic synthetic "audio" — 300 KB pattern (a ~2-min opus note's size class)
const audio = Buffer.alloc(300000);
for (let i = 0; i < audio.length; i++) audio[i] = (i * 31 + 7) % 251;
const audioHash = sha(audio);

(async () => {
  const kem = (await import("../public/vendor/mlkem.js")).ml_kem768;

  /* ---- identities: A plain, B with a hybrid bundle ---- */
  const ak = await VC.generateIdentityKeys(); const afp = await VC.fingerprintOf(ak.pub);
  await api("/api/identities", "POST", { handle: A, fingerprint: afp, publicKey: ak.pub });
  const bk = await VC.generateIdentityKeys(); const bfp = await VC.fingerprintOf(bk.pub);
  await api("/api/identities", "POST", { handle: B, fingerprint: bfp, publicKey: bk.pub });
  const bSign = await VR.generateSigningKeys(), bSpk = await VR.genECDH();
  const bPq = kem.keygen();
  const bSig = await VR.signBundle(bSign.priv, bSpk.pub, bPq.publicKey);
  await api("/api/prekeys", "POST", { handle: B, signingPub: bSign.pub, signedPrekeyPub: bSpk.pub, spkSignature: bSig, pqPub: u8b64(bPq.publicKey), pqSignature: null });

  const conv = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
  const cid = conv.d.id;

  /* ---- 1) legacy path ---- */
  const keyA = await VC.sharedKey(ak.priv, bk.pub), keyB = await VC.sharedKey(bk.priv, ak.pub);
  const envText = voiceEnvelope(audio, "audio/webm;codecs=opus", 118);
  const sealed = await VC.encryptText(keyA, envText);
  await postMsg(cid, A, sealed.ciphertext, sealed.iv);
  let inbox = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(B));
  let stored = inbox.d.messages[inbox.d.messages.length - 1];
  check("server stores the voice note as opaque ciphertext only",
    !stored.ciphertext.includes("CCVOICE1") && !stored.ciphertext.includes(audio.toString("base64").slice(0, 64)));
  const ptBack = await VC.decryptText(keyB, stored.ciphertext, stored.iv);
  const parsed = parseVoice(ptBack);
  check("legacy path: envelope round-trips (mime + duration intact)",
    !!parsed && parsed.mime === "audio/webm;codecs=opus" && parsed.dur === 118);
  check("legacy path: audio bytes byte-identical",
    !!parsed && sha(Buffer.from(parsed.data, "base64")) === audioHash);

  /* ---- 2) ratchet (hybrid) path ---- */
  const got = await api("/api/prekeys?handle=" + encodeURIComponent(B));
  const bun = got.d.bundle;
  const enc = kem.encapsulate(b64u8(bun.pq_pub));
  const sA = await VR.sessionInitInitiator({ myIdPriv: ak.priv, peerIdPub: bk.pub, peerSpkPub: bun.signed_prekey_pub, pqSecret: enc.sharedSecret, pqCtB64: u8b64(enc.cipherText) });
  const env2 = await VR.ratchetEncrypt(sA, voiceEnvelope(audio, "audio/mp4", 97), cid + "|cc-sealed-v2", A);
  await postMsg(cid, A, VR.envelopeToWire(env2), env2.iv);
  inbox = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(B));
  stored = inbox.d.messages[inbox.d.messages.length - 1];
  check("ratchet path: wire format is a V2. envelope", stored.ciphertext.startsWith("V2."));
  const envBack = VR.wireToEnvelope(stored.ciphertext);
  const ss = kem.decapsulate(b64u8(envBack.init.pqct), bPq.secretKey);
  const sB = await VR.sessionInitResponder({ myIdPriv: bk.priv, mySpkPriv: bSpk.priv, peerIdPub: ak.pub, init: envBack.init, pqSecret: ss });
  const pt2 = await VR.ratchetDecrypt(sB, envBack, cid + "|cc-sealed-v2", A);
  const parsed2 = parseVoice(pt2);
  check("ratchet path: envelope round-trips, audio byte-identical (PQ session)",
    !!parsed2 && parsed2.mime === "audio/mp4" && sha(Buffer.from(parsed2.data, "base64")) === audioHash && sB.pq === true);

  /* ---- 3) ciphertext cap ---- */
  const over = await postMsg(cid, A, "A".repeat(1000001), "AAAA", true);
  check("ciphertext over the 1,000,000-char cap refused (400)", over.status === 400, over.d.error || "");
  const atCap = await postMsg(cid, A, "A".repeat(1000000), "AAAA");
  check("ciphertext exactly at the cap accepted", atCap.status === 201);

  /* ---- 4) static client wiring ---- */
  const home = await (await fetch(base + "/")).text();
  check("client ships the mic button + MediaRecorder + voice envelope",
    home.includes('id="btnMic"') && home.includes("MediaRecorder") && home.includes("CCVOICE1"));
  check("client ships the disappearing-texts control",
    home.includes('id="disappearSel"') && home.includes("/api/conversations/disappear"));
  check("client ships the alerts toggle + push subscribe path",
    home.includes('id="btnPush"') && home.includes("/api/push/subscribe"));
  const sw = await fetch(base + "/sw.js");
  const swText = await sw.text();
  check("service worker served, fixed zero-content notification text",
    sw.status === 200 && swText.includes("You have a sealed message") && swText.includes("Tienes un mensaje sellado"));
  const csp = (await fetch(base + "/")).headers.get("content-security-policy") || "";
  check("CSP allows the app's own service worker (worker-src 'self')", /worker-src 'self'/.test(csp));

  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.message); process.exit(2); });
