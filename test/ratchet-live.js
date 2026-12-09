// API-level ratchet integration test against a running server (local or live).
// Exercises: prekey bundle registration + set-once signing-key binding,
// bundle fetch + signature verification, mixed legacy/v2 channel (legacy
// message first, then hybrid ratcheted messages), outsider rejection,
// /security page, and the strict security-header set.
// Usage: node test/ratchet-live.js <baseURL> <tag>
require("../public/crypto.js");
require("../public/ratchet.js");
const VC = globalThis.VaultCrypto, VR = globalThis.VaultRatchet;
const base = process.argv[2];
const tag = process.argv[3] || "r" + Date.now().toString(36);
const A = "@ra-" + tag, B = "@rb-" + tag, X = "@rx-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const u8b64 = (u) => Buffer.from(u).toString("base64");
const b64u8 = (s) => Uint8Array.from(Buffer.from(s, "base64"));

async function api(path, method, body, expectErr) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!expectErr && !r.ok) throw new Error(path + " -> " + r.status + " " + (d.error || ""));
  return { status: r.status, d, headers: r.headers };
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
async function makeParty(handle, kem, withPQ) {
  const id = await VC.generateIdentityKeys();
  const fp = await VC.fingerprintOf(id.pub);
  await api("/api/identities", "POST", { handle, fingerprint: fp, publicKey: id.pub });
  const sign = await VR.generateSigningKeys();
  const spk = await VR.genECDH();
  let pqPriv = null, pqPubB64 = null, pqBytes = null;
  if (withPQ) { const kp = kem.keygen(); pqPriv = kp.secretKey; pqBytes = kp.publicKey; pqPubB64 = u8b64(kp.publicKey); }
  const sig = await VR.signBundle(sign.priv, spk.pub, pqBytes);
  const reg = await api("/api/prekeys", "POST", { handle, signingPub: sign.pub, signedPrekeyPub: spk.pub, spkSignature: sig, pqPub: pqPubB64, pqSignature: null });
  return { handle, id, fp, sign, spk, pqPriv, reg };
}

(async () => {
  const kem = (await import("../public/vendor/mlkem.js")).ml_kem768;
  const a = await makeParty(A, kem, true), b = await makeParty(B, kem, true);
  const x = await VC.generateIdentityKeys(); const xfp = await VC.fingerprintOf(x.pub);
  await api("/api/identities", "POST", { handle: X, fingerprint: xfp, publicKey: x.pub });
  check("bundles registered (hybrid)", a.reg.status === 201 && a.reg.d.pq === true);

  const rogue = await VR.generateSigningKeys();
  const swap = await api("/api/prekeys", "POST", { handle: A, signingPub: rogue.pub, signedPrekeyPub: a.spk.pub, spkSignature: "x", pqPub: null, pqSignature: null }, true);
  check("signing-key swap refused (set-once binding)", swap.status === 409, swap.d.error || "");

  const got = await api("/api/prekeys?handle=" + encodeURIComponent(B));
  const bun = got.d.bundle;
  check("bundle fetch + directory cross-check", !!bun && JSON.stringify(bun.directory_signing_pub) === JSON.stringify(b.sign.pub));
  check("bundle signature verifies client-side", await VR.verifyBundle(bun.signing_pub, bun.signed_prekey_pub, b64u8(bun.pq_pub), bun.spk_signature));
  const none = await api("/api/prekeys?handle=" + encodeURIComponent(X), "GET", null, true);
  check("no bundle -> 404 for legacy-only identity", none.status === 404 && none.d.bundle === false);

  await api("/api/contacts", "POST", { owner: A, contactHandle: B, fingerprint: b.fp });
  await api("/api/contacts", "POST", { owner: B, contactHandle: A, fingerprint: a.fp });
  const conv = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
  const cid = conv.d.id;

  // 1) legacy message first (pre-hardening client)
  const legacyKeyA = await VC.sharedKey(a.id.priv, b.id.pub), legacyKeyB = await VC.sharedKey(b.id.priv, a.id.pub);
  const leg = await VC.encryptText(legacyKeyA, "LEGACY-" + tag);
  await postMsg(cid, A, leg.ciphertext, leg.iv);

  // 2) hybrid ratchet session over the same channel
  const enc = kem.encapsulate(b64u8(bun.pq_pub));
  let sA = await VR.sessionInitInitiator({ myIdPriv: a.id.priv, peerIdPub: b.id.pub, peerSpkPub: bun.signed_prekey_pub, pqSecret: enc.sharedSecret, pqCtB64: u8b64(enc.cipherText) });
  const adA = cid + "|cc-sealed-v2", adB = cid + "|cc-sealed-v2";
  const envs = [];
  for (let i = 0; i < 3; i++) {
    const e = await VR.ratchetEncrypt(sA, "V2MSG-" + tag + "-" + i, adA, A);
    const w = VR.envelopeToWire(e);
    envs.push(e);
    await postMsg(cid, A, w, e.iv);
  }
  const inbox = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(B));
  const msgs = inbox.d.messages;
  check("server stored legacy + V2. envelopes opaquely", msgs.length === 4 && msgs[1].ciphertext.startsWith("V2.") && !JSON.stringify(msgs).includes("V2MSG-") && !JSON.stringify(msgs).includes("LEGACY-"));
  const legBack = await VC.decryptText(legacyKeyB, msgs[0].ciphertext, msgs[0].iv);
  check("legacy message in mixed channel still decrypts", legBack === "LEGACY-" + tag);
  const firstEnv = VR.wireToEnvelope(msgs[1].ciphertext);
  const ss = kem.decapsulate(b64u8(firstEnv.init.pqct), b.pqPriv);
  let sB = await VR.sessionInitResponder({ myIdPriv: b.id.priv, mySpkPriv: b.spk.priv, peerIdPub: a.id.pub, init: firstEnv.init, pqSecret: ss });
  let okAll = true;
  for (let i = 0; i < 3; i++) okAll = okAll && (await VR.ratchetDecrypt(sB, VR.wireToEnvelope(msgs[1 + i].ciphertext), adA, A)) === "V2MSG-" + tag + "-" + i;
  check("hybrid ratcheted messages decrypt on peer device", okAll && sB.pq === true);
  const repE = await VR.ratchetEncrypt(sB, "V2REPLY-" + tag, adB, B);
  await postMsg(cid, B, VR.envelopeToWire(repE), repE.iv);
  const inboxA = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(A));
  const repBack = await VR.ratchetDecrypt(sA, VR.wireToEnvelope(inboxA.d.messages[inboxA.d.messages.length - 1].ciphertext), adB, B);
  check("ratcheted reply decrypts (PCS step both ways)", repBack === "V2REPLY-" + tag);

  const outRead = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(X), "GET", null, true);
  check("outsider still cannot read channel", outRead.status === 403);

  // headers + security page (raw fetch)
  const home = await fetch(base + "/");
  const csp = home.headers.get("content-security-policy") || "";
  check("strict CSP on app page", csp.includes("default-src 'none'") && csp.includes("script-src 'self'") && csp.includes("sha256-") && !/script-src[^;]*unsafe-inline/.test(csp), csp.slice(0, 90) + "…");
  check("security headers present", (home.headers.get("referrer-policy") || "") === "no-referrer" && (home.headers.get("x-frame-options") || "") === "DENY" && !!(home.headers.get("strict-transport-security")));
  const sec = await fetch(base + "/security");
  const secBody = await sec.text();
  check("/security page live and truthful", sec.status === 200 && secBody.includes("Double Ratchet") && secBody.includes("ML-KEM-768") && secBody.includes("Honest limits") && secBody.includes("Not stored by the app") && secBody.includes("Sealed sender"));
  const vend = await fetch(base + "/vendor/mlkem.js");
  check("vendored ML-KEM served same-origin", vend.status === 200 && (vend.headers.get("content-type") || "").includes("javascript"));

  console.log(fails === 0 ? "ALL RATCHET-LIVE CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.stack || e.message); process.exit(2); });
