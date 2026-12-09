// Ratchet protocol tests — pure (no server): two parties exchange envelopes
// through an in-memory transport. Covers X3DH agreement (classical + hybrid
// ML-KEM), Double Ratchet conversations, out-of-order delivery, skipped-key
// handling, tamper rejection, and the FORWARD-SECRECY compromise test:
// a state snapshot taken AFTER messages were exchanged must NOT decrypt
// earlier messages. Also legacy-path regressions (crypto.js static ECDH,
// agent soloKey v1/v2).
// Usage: node test/ratchet.js
require("../public/crypto.js");
require("../public/ratchet.js");
const VC = globalThis.VaultCrypto, VR = globalThis.VaultRatchet;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const clone = (o) => JSON.parse(JSON.stringify(o)); // states are JSON-safe

async function makeParty(withPQ, kem) {
  const id = await VC.generateIdentityKeys();
  const sign = await VR.generateSigningKeys();
  const spk = await VR.genECDH();
  let pq = null;
  if (withPQ) {
    const kp = kem.keygen();
    pq = { pub: kp.publicKey, priv: kp.secretKey };
  }
  const sig = await VR.signBundle(sign.priv, spk.pub, pq ? pq.pub : null);
  return {
    id, sign, spk, pq,
    bundle: { signingPub: sign.pub, signedPrekeyPub: spk.pub, spkSignature: sig,
              pqPub: pq ? Buffer.from(pq.pub).toString("base64") : null },
  };
}
async function initiatorSession(me, peer, kem) {
  let pqSecret = null, pqCtB64 = null;
  if (peer.bundle.pqPub && kem) {
    const e = kem.encapsulate(Uint8Array.from(Buffer.from(peer.bundle.pqPub, "base64")));
    pqSecret = e.sharedSecret; pqCtB64 = Buffer.from(e.cipherText).toString("base64");
  }
  return VR.sessionInitInitiator({ myIdPriv: me.id.priv, peerIdPub: peer.id.pub, peerSpkPub: peer.spk.pub, pqSecret, pqCtB64 });
}
async function responderSession(me, initEnv, peer, kem) {
  let pqSecret = null;
  if (initEnv.init && initEnv.init.pqct && me.pq) {
    pqSecret = kem.decapsulate(Uint8Array.from(Buffer.from(initEnv.init.pqct, "base64")), me.pq.priv);
  }
  return VR.sessionInitResponder({ myIdPriv: me.id.priv, mySpkPriv: me.spk.priv, peerIdPub: peer.id.pub, init: initEnv.init, pqSecret });
}
const AD = "conv-test|@alice";

(async () => {
  const kem = (await import("../public/vendor/mlkem.js")).ml_kem768;

  // --- vendored ML-KEM sanity ---
  const kp = kem.keygen();
  const enc1 = kem.encapsulate(kp.publicKey);
  check("ML-KEM-768 vendored roundtrip", Buffer.from(kem.decapsulate(enc1.cipherText, kp.secretKey)).equals(Buffer.from(enc1.sharedSecret)),
    "pub " + kp.publicKey.length + "B, ct " + enc1.cipherText.length + "B");

  // --- bundle signature ---
  const alice = await makeParty(true, kem), bob = await makeParty(true, kem);
  check("bundle signature verifies", await VR.verifyBundle(bob.sign.pub, bob.spk.pub, bob.pq.pub, bob.bundle.spkSignature));
  check("bundle signature rejects tampered prekey", !(await VR.verifyBundle(bob.sign.pub, alice.spk.pub, bob.pq.pub, bob.bundle.spkSignature)));

  // --- hybrid session: conversation both ways ---
  let sA = await initiatorSession(alice, bob, kem);
  const first = await VR.ratchetEncrypt(sA, "hello bob — hybrid", AD);
  check("initiator session is hybrid (PQ)", sA.pq === true && !!(first.init && first.init.pqct));
  let sB = await responderSession(bob, first, alice, kem);
  check("responder derived hybrid session", sB.pq === true);
  check("first hybrid message decrypts", (await VR.ratchetDecrypt(sB, first, AD)) === "hello bob — hybrid");

  const wire = [];
  for (let i = 0; i < 5; i++) wire.push(await VR.ratchetEncrypt(sB, "bob msg " + i, "conv-test|@bob"));
  let allOk = true;
  for (let i = 0; i < 5; i++) allOk = allOk && (await VR.ratchetDecrypt(sA, wire[i], "conv-test|@bob")) === "bob msg " + i;
  check("5 return messages decrypt (ratchet steps both ways)", allOk);
  check("init block dropped after session established", sA.pendingInit === null);

  // per-message keys differ: same plaintext -> different ciphertext
  const d1 = await VR.ratchetEncrypt(sA, "same text", AD), d2 = await VR.ratchetEncrypt(sA, "same text", AD);
  check("per-message keys differ (same plaintext, different ct)", d1.ct !== d2.ct && d1.h.n !== d2.h.n);
  await VR.ratchetDecrypt(sB, d1, AD); await VR.ratchetDecrypt(sB, d2, AD);

  // --- out-of-order delivery with skipped keys ---
  const ooo = [];
  for (let i = 0; i < 5; i++) ooo.push(await VR.ratchetEncrypt(sA, "ooo " + i, AD));
  const order = [2, 0, 4, 1, 3]; let oooOk = true;
  for (const idx of order) oooOk = oooOk && (await VR.ratchetDecrypt(sB, ooo[idx], AD)) === "ooo " + idx;
  check("out-of-order delivery decrypts via skipped keys", oooOk);
  check("replay of consumed message rejected", (await VR.ratchetDecrypt(sB, ooo[1], AD)) === null);

  // --- tamper rejection ---
  const t1 = await VR.ratchetEncrypt(sA, "integrity", AD);
  const tBad = clone(t1); tBad.ct = (tBad.ct[0] === "A" ? "B" : "A") + tBad.ct.slice(1);
  check("tampered ciphertext rejected (GCM+AD)", (await VR.ratchetDecrypt(sB, tBad, AD)) === null);
  const t2 = await VR.ratchetEncrypt(sA, "integrity 2", AD); // t1 was consumed by failed attempt? no: failed decrypt must not burn the key
  check("chain still healthy after tamper attempt", (await VR.ratchetDecrypt(sB, t1, AD)) === "integrity" && (await VR.ratchetDecrypt(sB, t2, AD)) === "integrity 2");

  // --- FORWARD SECRECY: compromise snapshot cannot decrypt earlier messages ---
  const early = [];
  for (let i = 0; i < 4; i++) early.push(await VR.ratchetEncrypt(sA, "early secret " + i, AD));
  for (const e of early) await VR.ratchetDecrypt(sB, e, AD);
  const snapB = clone(sB), snapA = clone(sA);           // attacker steals BOTH devices' stored state NOW
  const sB2 = clone(snapB), sA2 = clone(snapA);
  check("COMPROMISE: snapshot of B cannot decrypt earlier A->B message", (await VR.ratchetDecrypt(sB2, early[1], AD)) === null);
  check("COMPROMISE: snapshot of A cannot decrypt earlier A->B message", (await VR.ratchetDecrypt(sA2, early[2], AD)) === null);
  const late = await VR.ratchetEncrypt(sA, "after snapshot", AD);
  check("conversation continues after snapshot (sanity)", (await VR.ratchetDecrypt(sB, late, AD)) === "after snapshot");

  // --- classical-only session (bundle without PQ) ---
  const carol = await makeParty(false, kem), dave = await makeParty(false, kem);
  let sC = await initiatorSession(carol, dave, kem);
  const cm = await VR.ratchetEncrypt(sC, "classical only", AD);
  let sD = await responderSession(dave, cm, carol, kem);
  check("classical X3DH session works (no PQ)", sC.pq === false && (await VR.ratchetDecrypt(sD, cm, AD)) === "classical only");

  // --- wire format ---
  const w = VR.envelopeToWire(cm);
  check("wire format roundtrip + legacy discrimination", VR.isRatchetWire(w) && VR.wireToEnvelope(w).h.n === 0 && !VR.isRatchetWire("aGVsbG8="));

  // --- legacy regressions (crypto.js) ---
  const li1 = await VC.generateIdentityKeys(), li2 = await VC.generateIdentityKeys();
  const lk1 = await VC.sharedKey(li1.priv, li2.pub), lk2 = await VC.sharedKey(li2.priv, li1.pub);
  const lsealed = await VC.encryptText(lk1, "legacy static message");
  check("legacy static-ECDH path unchanged", (await VC.decryptText(lk2, lsealed.ciphertext, lsealed.iv)) === "legacy static message");
  const fp = await VC.fingerprintOf(li1.pub);
  const soloOld = await VC.soloKey(fp, "chan-x");
  const soloNew1 = await VC.soloKeyV2(li1.priv, "chan-x");
  const soloNew2 = await VC.soloKeyV2(li2.priv, "chan-x");
  const sOld = await VC.encryptText(soloOld, "old agent msg");
  check("agent soloKey v1 (legacy) still decrypts", (await VC.decryptText(soloOld, sOld.ciphertext, sOld.iv)) === "old agent msg");
  const sNew = await VC.encryptText(soloNew1, "new agent msg");
  check("agent soloKey v2 decrypts for key holder", (await VC.decryptText(soloNew1, sNew.ciphertext, sNew.iv)) === "new agent msg");
  check("agent soloKey v2 NOT derivable from public fingerprint alone", (await VC.decryptText(soloOld, sNew.ciphertext, sNew.iv)) === null
    && (await VC.decryptText(soloNew2, sNew.ciphertext, sNew.iv)) === null);

  console.log(fails === 0 ? "ALL RATCHET CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.stack || e.message); process.exit(2); });
