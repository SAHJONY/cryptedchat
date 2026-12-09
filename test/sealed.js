// Sealed sender (Phase 1, 2026-11-26) verification for CryptedChat.
// Against a running instance WITH direct DB access (VAULT_TEST_DB=<path>,
// node:sqlite — same pattern as test/disappear.js). Asserts:
//   - the messages table has NO sender column after migration;
//   - stored message rows contain NEITHER participant's handle anywhere;
//   - legacy messages carry the sender INSIDE the envelope (wrapSealed)
//     and the recipient verifies it; pre-migration raw legacy plaintext
//     still decrypts and renders exactly as before;
//   - ratcheted (V2) messages assert the sender in the authenticated
//     payload under the NEW AD (conversation id + protocol tag); a forged
//     in-envelope sender is rejected by the receiving crypto path and
//     burns no chain state; a pre-migration ratchet message (old AD,
//     no envelope) still decrypts via the fallback AD;
//   - posting is authorized by a conversation-scoped token: wrong,
//     absent, and other-conversation tokens are all refused (403), an
//     outsider cannot even mint one, and the DB stores only token
//     SHA-256 hashes (the disclosed handle mapping lives in the token
//     table only — see /security);
//   - GET /api/messages responses carry no per-message sender.
// Usage: VAULT_TEST_DB=/tmp/.../vault.db node test/sealed.js <baseURL> <tag>
const crypto = require("crypto");
require("../public/crypto.js");
require("../public/ratchet.js");
const VC = globalThis.VaultCrypto, VR = globalThis.VaultRatchet;
const base = process.argv[2];
const tag = (process.argv[3] || "ss" + Date.now().toString(36)).toLowerCase();
const A = "@sa-" + tag, B = "@sb-" + tag, X = "@sx-" + tag;
const NEW_AD_SUFFIX = "|cc-sealed-v2";
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const u8b64 = (u) => Buffer.from(u).toString("base64");
const b64u8 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
const sha256hex = (s) => crypto.createHash("sha256").update(s).digest("hex");

async function api(path, method, body, expectErr) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!expectErr && !r.ok) throw new Error(path + " -> " + r.status + " " + (d.error || ""));
  return { status: r.status, d };
}
async function makeIdentity(handle) {
  const keys = await VC.generateIdentityKeys();
  const fp = await VC.fingerprintOf(keys.pub);
  await api("/api/identities", "POST", { handle, fingerprint: fp, publicKey: keys.pub });
  return { handle, fp, pub: keys.pub, priv: keys.priv };
}
async function getToken(cid, handle, expectErr) {
  const t = await api("/api/conversations/token", "POST", { conversationId: cid, participant: handle }, expectErr);
  return t;
}
async function postRaw(cid, body, expectErr) {
  return api("/api/messages", "POST", Object.assign({ conversationId: cid }, body), expectErr);
}

(async () => {
  const kem = (await import("../public/vendor/mlkem.js")).ml_kem768;
  const DB = process.env.VAULT_TEST_DB;
  if (!DB) { console.error("VAULT_TEST_DB env required (DB-inspection assertions are the point of this suite)"); process.exit(2); }
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync(DB, { readOnly: true });
  const dbAll = (sql, ...ps) => db.prepare(sql).all(...ps);
  const dbJson = (sql, ...ps) => JSON.stringify(dbAll(sql, ...ps));

  /* ---- identities; B registers a hybrid bundle for the ratchet leg ---- */
  const a = await makeIdentity(A), b = await makeIdentity(B);
  await makeIdentity(X);
  const bSign = await VR.generateSigningKeys(), bSpk = await VR.genECDH();
  const bPq = kem.keygen();
  const bSig = await VR.signBundle(bSign.priv, bSpk.pub, bPq.publicKey);
  await api("/api/prekeys", "POST", { handle: B, signingPub: bSign.pub, signedPrekeyPub: bSpk.pub, spkSignature: bSig, pqPub: u8b64(bPq.publicKey), pqSignature: null });

  const conv = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
  const cid = conv.d.id;
  check("conversation created; open call issued the caller a posting token",
    !!cid && typeof conv.d.postingToken === "string" && conv.d.postingToken.length === 64);

  /* ---- tokens ---- */
  const tokA = (await getToken(cid, A)).d.postingToken;
  const tokB = (await getToken(cid, B)).d.postingToken;
  check("each participant mints a distinct 64-hex posting token",
    !!tokA && !!tokB && tokA !== tokB && /^[a-f0-9]{64}$/.test(tokA));
  const outTok = await getToken(cid, X, true);
  check("outsider cannot mint a posting token (403)", outTok.status === 403);
  const conv2 = await api("/api/conversations", "POST", { a: A, b: X, kind: "peer" });
  const tokA2 = (await getToken(conv2.d.id, A)).d.postingToken;
  check("tokens are conversation-scoped (a second channel mints a different token)",
    !!tokA2 && tokA2 !== tokA);

  /* ---- schema: no sender on messages; token table stores hashes only ---- */
  const mcols = dbAll("PRAGMA table_info(messages)").map((r) => r.name);
  check("DB: messages table has NO sender column", !mcols.includes("sender"),
    "cols=" + mcols.join(","));
  const trows = dbAll("SELECT * FROM conversation_tokens WHERE conversation_id=?", cid);
  const tjson = JSON.stringify(trows);
  check("DB: token table holds the SHA-256 hash of A's token, never the token itself",
    trows.some((r) => r.token_hash === sha256hex(tokA)) && !tjson.includes(tokA) && !tjson.includes(tokB));
  check("DB: token table's only handle mapping is participant-level (disclosed design)",
    trows.length >= 2 && trows.every((r) => r.handle === A || r.handle === B));

  const keyA = await VC.sharedKey(a.priv, b.pub), keyB = await VC.sharedKey(b.priv, a.pub);
  async function postAs(handle, tok, sealed) {
    return postRaw(cid, { token: tok, ciphertext: sealed.ciphertext, iv: sealed.iv });
  }
  async function lastMsg(as) {
    const r = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(as));
    return r.d.messages[r.d.messages.length - 1];
  }

  /* ---- legacy sealed sender: sender inside the envelope ---- */
  const marker = "SEALED-LEGACY-" + tag;
  const sealed1 = await VC.encryptText(keyA, VC.wrapSealed(marker, A));
  const p1 = await postAs(A, tokA, sealed1);
  check("legacy sealed message posts with a token (201)", p1.status === 201);
  const m1 = await lastMsg(B);
  check("GET /api/messages carries NO per-message sender field",
    !!m1 && !("sender" in m1) && m1.ciphertext === sealed1.ciphertext);
  const rawBack = await VC.decryptText(keyB, m1.ciphertext, m1.iv);
  const un1 = VC.unwrapSealed(rawBack);
  check("recipient verifies the in-envelope sender (legacy) and reads the body",
    !!un1 && !un1.invalid && un1.from === A && un1.body === marker);

  /* ---- token authorization failures ---- */
  const sealedX = await VC.encryptText(keyA, VC.wrapSealed("NOPE-" + tag, A));
  const wrong = await postRaw(cid, { token: "0".repeat(64), ciphertext: sealedX.ciphertext, iv: sealedX.iv }, true);
  check("wrong posting token rejected (403)", wrong.status === 403);
  const absent = await postRaw(cid, { ciphertext: sealedX.ciphertext, iv: sealedX.iv }, true);
  check("absent posting token rejected (403)", absent.status === 403);
  const cross = await postRaw(cid, { token: tokA2, ciphertext: sealedX.ciphertext, iv: sealedX.iv }, true);
  check("a valid token for ANOTHER conversation is rejected here (403)", cross.status === 403);
  const senderOnly = await postRaw(cid, { sender: A, ciphertext: sealedX.ciphertext, iv: sealedX.iv }, true);
  check("a sender handle alone authorizes nothing anymore (403)", senderOnly.status === 403);

  /* ---- mixed era: pre-migration legacy plaintext (raw, unwrapped) ---- */
  const oldMarker = "PREMIGRATION-LEGACY-" + tag;
  const sealedOld = await VC.encryptText(keyA, oldMarker);
  await postAs(A, tokA, sealedOld);
  const mOld = await lastMsg(B);
  const rawOld = await VC.decryptText(keyB, mOld.ciphertext, mOld.iv);
  check("pre-migration legacy plaintext still decrypts exactly as before",
    rawOld === oldMarker && VC.unwrapSealed(rawOld) === null);

  /* ---- ratchet: old-AD era, sealed era, forgery, recovery ---- */
  const got = await api("/api/prekeys?handle=" + encodeURIComponent(B));
  const bun = got.d.bundle;
  const enc = kem.encapsulate(b64u8(bun.pq_pub));
  const sA = await VR.sessionInitInitiator({ myIdPriv: a.priv, peerIdPub: b.pub, peerSpkPub: bun.signed_prekey_pub, pqSecret: enc.sharedSecret, pqCtB64: u8b64(enc.cipherText) });
  const newAD = cid + NEW_AD_SUFFIX, oldAD = cid + "|" + A;
  let sB = null;
  async function sendRatchet(env) {
    const w = VR.envelopeToWire(env);
    const tok = (await getToken(cid, A)).d.postingToken;
    await postRaw(cid, { token: tok, ciphertext: w, iv: env.iv });
    const stored = await lastMsg(B);
    return VR.wireToEnvelope(stored.ciphertext);
  }
  async function recvRatchet(env) {
    if (!sB) {
      const ss = kem.decapsulate(b64u8(env.init.pqct), bPq.secretKey);
      sB = await VR.sessionInitResponder({ myIdPriv: b.priv, mySpkPriv: bSpk.priv, peerIdPub: a.pub, init: env.init, pqSecret: ss });
    }
    return sB;
  }
  // 1) pre-migration construction: old AD (cid|sender), NO in-envelope sender
  const eOld = await VR.ratchetEncrypt(sA, "PREMIGRATION-V2-" + tag, oldAD);
  const stOld = await sendRatchet(eOld);
  await recvRatchet(stOld);
  const ptOld = await VR.ratchetDecrypt(sB, stOld, [newAD, oldAD], A);
  check("mixed-era: pre-migration ratchet message (old AD) still decrypts via the fallback",
    ptOld === "PREMIGRATION-V2-" + tag && !stOld.sv);
  // 2) sealed construction: new AD + sender asserted inside the payload
  const eNew = await VR.ratchetEncrypt(sA, "SEALED-V2-" + tag, newAD, A);
  const stNew = await sendRatchet(eNew);
  const ptNew = await VR.ratchetDecrypt(sB, stNew, newAD, A);
  check("sealed ratchet message decrypts; in-envelope sender verified against the known peer",
    ptNew === "SEALED-V2-" + tag && stNew.sv === 1);
  // 3) forgery: A's chain, but the envelope claims the sender is B
  const eForged = await VR.ratchetEncrypt(sA, "FORGED-" + tag, newAD, B);
  const stForged = await sendRatchet(eForged);
  const ptForged = await VR.ratchetDecrypt(sB, stForged, newAD, A);
  check("forged in-envelope sender is REJECTED by the receiving crypto path", ptForged === null);
  // 4) the rejection burned no state: the next genuine message decrypts
  const eNext = await VR.ratchetEncrypt(sA, "AFTER-FORGERY-" + tag, newAD, A);
  const stNext = await sendRatchet(eNext);
  const ptNext = await VR.ratchetDecrypt(sB, stNext, newAD, A);
  check("chain state unburned by the forgery — next genuine message decrypts (skipped key)",
    ptNext === "AFTER-FORGERY-" + tag);

  /* ---- DB inspection: no handle anywhere in any stored message row ---- */
  const allRows = dbJson("SELECT * FROM messages WHERE conversation_id=?", cid);
  check("DB: NO stored message row contains either participant's handle anywhere",
    dbAll("SELECT * FROM messages WHERE conversation_id=?", cid).length >= 6 &&
    !allRows.includes(A) && !allRows.includes(B));
  const allTokJson = dbJson("SELECT * FROM messages");
  check("DB: no message row contains a posting token either",
    !allTokJson.includes(tokA) && !allTokJson.includes(tokB));

  /* ---- client wiring (static) ---- */
  const home = await (await fetch(base + "/")).text();
  check("client ships token storage + token post path + sealed envelope",
    home.includes("vaultPostTokens") && home.includes("/api/conversations/token") && home.includes("wrapSealed"));

  db.close();
  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.stack || e.message); process.exit(2); });
