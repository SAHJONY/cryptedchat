// CryptedChat ratchet.js — forward secrecy for person-to-person channels.
//
// SESSION SETUP (X3DH-style, draft composition of standard primitives):
//   DH1 = DH(initiator identity,  responder signed prekey)
//   DH2 = DH(initiator ephemeral, responder identity)
//   DH3 = DH(initiator ephemeral, responder signed prekey)
//   [PQ]  ss = ML-KEM-768 decapsulated secret, when the responder's bundle
//         carries a signed ML-KEM key and the initiator encapsulated to it
//         (PQXDH-style hybrid: classical + post-quantum in one HKDF input).
//   SK  = HKDF-SHA256(salt=0^32, IKM=DH1||DH2||DH3[||ss], info="CryptedChat-X3DH-v2")
// The responder's signed prekey and ML-KEM key are authenticated by the
// responder's ECDSA signing key; that signing key is bound to the identity
// through the safety number users compare out-of-band (see /security).
// One-time prekeys are NOT used in this version (documented limit).
//
// DOUBLE RATCHET (Signal protocol structure):
//   KDF_RK(rk, dhOut) = HKDF-SHA256(ikm=dhOut, salt=rk, info="CryptedChat-RatchetRoot-v2", 64B)
//   KDF_CK(ck): messageKey = HMAC-SHA256(ck, 0x01); nextCk = HMAC-SHA256(ck, 0x02)
//   Each message is AES-256-GCM under its own message key, with the header
//   (ratchet public key, previous-chain length, counter) bound as associated
//   data together with conversation id + a protocol tag. (Pre-2026-11-26
//   messages bound conversation id + sender handle instead; that AD
//   construction is kept as a decrypt-only fallback — see ratchetDecrypt's
//   AD list.) SEALED SENDER (2026-11-26): when the sender handle is passed
//   to ratchetEncrypt it is asserted INSIDE the encrypted payload (a
//   versioned wrapper, envelope flag sv=1 — the flag reveals nothing but
//   the protocol version) and ratchetDecrypt verifies it against the
//   expected peer before returning the body; a mismatch is a reject and
//   burns no chain state. Message keys are
//   deleted after use; skipped-message keys are kept (bounded) only until
//   the out-of-order message arrives, then deleted. Chain keys only move
//   forward (HMAC is one-way), so a later state snapshot cannot decrypt
//   earlier messages — forward secrecy. New DH ratchet steps restore
//   security after a compromise heals — post-compromise security.
//
// Wire format: the server stays an opaque relay. A ratcheted message is
// stored in the existing ciphertext field as "V2." + base64(JSON envelope):
//   { v:2, h:{dh:{x,y}, pn, n}, ct, iv, init?:{ek:{x,y}, pqct} }
// Anything without the "V2." prefix is a legacy (v1 static-ECDH) message
// and is decrypted by the legacy path in crypto.js — old channels and old
// messages keep working unchanged.
(function (g) {
  const subtle = g.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const MAX_GAP = 1000;        // max skipped messages derived in one step
  const MAX_SKIPPED = 2000;    // max stored skipped message keys

  // ---------- byte helpers ----------
  function b64(buf) {
    const u = new Uint8Array(buf); let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function unb64(s) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
  function b64urlToBytes(s) {
    return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")
      .padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
  }
  function concat(...arrs) {
    let n = 0; for (const a of arrs) n += a.length;
    const out = new Uint8Array(n); let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  const pubOnly = (jwk) => ({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
  const eqPub = (a, b) => !!(a && b && a.x === b.x && a.y === b.y);

  // ---------- primitives ----------
  async function importECDHPriv(jwk) { return subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]); }
  async function importECDHPub(jwk) { return subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []); }
  async function dh(privJwk, pubJwk) {
    const priv = await importECDHPriv(privJwk), pub = await importECDHPub(pubJwk);
    return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256));
  }
  async function genECDH() {
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    return { pub: await subtle.exportKey("jwk", kp.publicKey), priv: await subtle.exportKey("jwk", kp.privateKey) };
  }
  async function rawPub(jwk) {
    const k = await importECDHPub(jwk);
    return new Uint8Array(await subtle.exportKey("raw", k));
  }
  async function hkdf(ikm, salt, info, len) {
    const key = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    return new Uint8Array(await subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) }, key, len * 8));
  }
  async function hmac(keyBytes, data) {
    const key = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", key, data));
  }
  async function sha256Hex(bytes) {
    const h = await subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  async function pubId(jwk) { return (await sha256Hex(enc.encode(jwk.x + "." + jwk.y))).slice(0, 16); }
  async function kdfRK(rkBytes, dhOut) {
    const out = await hkdf(dhOut, rkBytes, "CryptedChat-RatchetRoot-v2", 64);
    return [out.slice(0, 32), out.slice(32, 64)];
  }
  async function kdfCK(ckBytes) {
    const mk = await hmac(ckBytes, new Uint8Array([0x01]));
    const next = await hmac(ckBytes, new Uint8Array([0x02]));
    return [next, mk];
  }
  async function aesEncrypt(mkBytes, plaintext, adStr) {
    const key = await subtle.importKey("raw", mkBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const iv = g.crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(adStr) }, key, enc.encode(plaintext));
    return { ct: b64(ct), iv: b64(iv) };
  }
  async function aesDecrypt(mkBytes, ctB64, ivB64, adStr) {
    try {
      const key = await subtle.importKey("raw", mkBytes, { name: "AES-GCM" }, false, ["decrypt"]);
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64(ivB64), additionalData: enc.encode(adStr) }, key, unb64(ctB64));
      return dec.decode(pt);
    } catch (e) { return null; }
  }
  const adFor = (adBase, h) => adBase + "|" + h.dh.x + "|" + h.pn + "|" + h.n;

  // ---------- signing keys + prekey bundles ----------
  async function generateSigningKeys() {
    const kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    return { pub: await subtle.exportKey("jwk", kp.publicKey), priv: await subtle.exportKey("jwk", kp.privateKey) };
  }
  const BUNDLE_LABEL = "CryptedChatPrekeyBundleV1";
  async function bundleBytes(spkPubJwk, pqPubBytes) {
    return concat(enc.encode(BUNDLE_LABEL), await rawPub(spkPubJwk), pqPubBytes || new Uint8Array(0));
  }
  async function signBundle(signPrivJwk, spkPubJwk, pqPubBytes) {
    const priv = await subtle.importKey("jwk", signPrivJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, await bundleBytes(spkPubJwk, pqPubBytes));
    return b64(sig);
  }
  async function verifyBundle(signPubJwk, spkPubJwk, pqPubBytes, sigB64) {
    try {
      const pub = await subtle.importKey("jwk", signPubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
      return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64(sigB64), await bundleBytes(spkPubJwk, pqPubBytes));
    } catch (e) { return false; }
  }
  // Safety number: fingerprint-style grouping over identity key + signing key.
  async function safetyNumber(idPubJwk, signPubJwk) {
    const raw = JSON.stringify({ id: pubOnly(idPubJwk), sign: signPubJwk ? pubOnly(signPubJwk) : null });
    const hex = (await sha256Hex(enc.encode(raw))).toUpperCase();
    return hex.match(/.{1,4}/g).slice(0, 12).join("-");
  }

  // ---------- X3DH ----------
  async function x3dhSK(dh1, dh2, dh3, pqSecret) {
    const ikm = pqSecret ? concat(dh1, dh2, dh3, pqSecret) : concat(dh1, dh2, dh3);
    return hkdf(ikm, new Uint8Array(32), "CryptedChat-X3DH-v2", 32);
  }
  async function sessionInitInitiator(o) {
    // o: { myIdPriv, peerIdPub, peerSpkPub, pqSecret?, pqCtB64? }
    const ek = await genECDH();
    const sk = await x3dhSK(
      await dh(o.myIdPriv, o.peerSpkPub),
      await dh(ek.priv, o.peerIdPub),
      await dh(ek.priv, o.peerSpkPub),
      o.pqSecret || null);
    const r0 = await genECDH();
    const [rk, cks] = await kdfRK(sk, await dh(r0.priv, o.peerSpkPub));
    return {
      v: 2, role: "init", rk: b64(rk), cks: b64(cks), ckr: null,
      dhPriv: r0.priv, dhPub: pubOnly(r0.pub), dhRemote: pubOnly(o.peerSpkPub),
      dhRemoteId: await pubId(o.peerSpkPub), bootstrapPriv: null,
      ns: 0, nr: 0, pn: 0, skipped: {},
      pq: !!o.pqSecret,
      pendingInit: { ek: pubOnly(ek.pub), pqct: o.pqCtB64 || null },
    };
  }
  async function sessionInitResponder(o) {
    // o: { myIdPriv, mySpkPriv, peerIdPub, init:{ek, pqct}, pqSecret? }
    const sk = await x3dhSK(
      await dh(o.mySpkPriv, o.peerIdPub),
      await dh(o.myIdPriv, o.init.ek),
      await dh(o.mySpkPriv, o.init.ek),
      o.pqSecret || null);
    return {
      v: 2, role: "resp", rk: b64(sk), cks: null, ckr: null,
      dhPriv: null, dhPub: null, dhRemote: null, dhRemoteId: null,
      bootstrapPriv: o.mySpkPriv,
      ns: 0, nr: 0, pn: 0, skipped: {},
      pq: !!o.pqSecret, pendingInit: null,
    };
  }

  // ---------- ratchet core ----------
  function storeSkipped(st, chainId, n, mkBytes) {
    st.skipped[chainId + ":" + n] = b64(mkBytes);
    const keys = Object.keys(st.skipped);
    while (keys.length > MAX_SKIPPED) { const k = keys.shift(); delete st.skipped[k]; }
  }
  async function skipKeys(st, chainId, until) {
    if (until - st.nr > MAX_GAP) throw new Error("skip gap too large");
    while (st.nr < until) {
      const [next, mk] = await kdfCK(unb64(st.ckr));
      st.ckr = b64(next); storeSkipped(st, chainId, st.nr, mk); st.nr++;
    }
  }
  // Sealed-sender payload wrapper — same versioned shape as crypto.js
  // wrapSealed, duplicated here so ratchet.js stays self-contained.
  const SEALED_PREFIX = "CCSEALED1\n";
  function unwrapSealed(pt) {
    if (typeof pt !== "string" || pt.indexOf(SEALED_PREFIX) !== 0) return null;
    try {
      const o = JSON.parse(pt.slice(SEALED_PREFIX.length));
      if (o && o.v === 1 && typeof o.from === "string" && typeof o.body === "string")
        return { from: o.from, body: o.body };
    } catch (e) {}
    return { invalid: true };
  }
  async function ratchetEncrypt(st, plaintext, adBase, from) {
    let payload = plaintext, sealedSender = false;
    if (from) {
      payload = SEALED_PREFIX + JSON.stringify({ v: 1, from, body: plaintext });
      sealedSender = true;
    }
    if (!st.cks) {
      // Sending ratchet step (responder's first send, or first send after a
      // receiving step): fresh keypair, PN = length of the previous chain.
      if (!st.dhRemote) throw new Error("no remote ratchet key yet");
      st.pn = st.ns; st.ns = 0;
      const kp = await genECDH();
      const [rk, cks] = await kdfRK(unb64(st.rk), await dh(kp.priv, st.dhRemote));
      st.rk = b64(rk); st.cks = b64(cks); st.dhPriv = kp.priv; st.dhPub = pubOnly(kp.pub);
    }
    const header = { dh: st.dhPub, pn: st.pn, n: st.ns };
    const [next, mk] = await kdfCK(unb64(st.cks));
    st.cks = b64(next); st.ns++;
    const { ct, iv } = await aesEncrypt(mk, payload, adFor(adBase, header));
    const env = { v: 2, h: header, ct, iv };
    if (sealedSender) env.sv = 1;
    if (st.pendingInit) env.init = st.pendingInit;
    return env;
  }
  async function ratchetDecrypt(st, env, adBase, expectFrom) {
    // Work on a clone and commit ONLY on successful decryption: a tampered
    // or mis-delivered message must never burn chain state / message keys.
    // adBase may be a LIST of AD bases (new construction first, then the
    // pre-sealed-sender cid|sender construction as a decrypt-only
    // fallback): each is tried on a FRESH clone, and only a fully
    // verified success commits. For sealed-sender envelopes (env.sv),
    // success additionally requires the in-envelope sender to parse and —
    // when expectFrom is given (the session's known peer) — to match it
    // exactly; a forged in-envelope sender is rejected like a tamper.
    const ads = Array.isArray(adBase) ? adBase : [adBase];
    for (const ad of ads) {
      const work = JSON.parse(JSON.stringify(st));
      let pt = await ratchetDecryptInner(work, env, ad);
      if (pt === null) continue;
      if (env && env.sv) {
        const un = unwrapSealed(pt);
        if (!un || un.invalid) continue;
        if (expectFrom && un.from !== expectFrom) continue;
        pt = un.body;
      }
      for (const k of Object.keys(st)) delete st[k];
      Object.assign(st, work);
      return pt;
    }
    return null;
  }
  async function ratchetDecryptInner(st, env, adBase) {
    if (!env || env.v !== 2 || !env.h) return null;
    const h = env.h;
    const rid = await pubId(h.dh);
    const skey = rid + ":" + h.n;
    if (st.skipped[skey]) {
      const mk = unb64(st.skipped[skey]); delete st.skipped[skey];
      return aesDecrypt(mk, env.ct, env.iv, adFor(adBase, h));
    }
    if (!eqPub(h.dh, st.dhRemote)) {
      try {
        if (st.ckr) await skipKeys(st, st.dhRemoteId, h.pn);
        const stepPriv = st.bootstrapPriv || st.dhPriv;
        if (!stepPriv) return null;
        const [rk, ckr] = await kdfRK(unb64(st.rk), await dh(stepPriv, h.dh));
        st.rk = b64(rk); st.ckr = b64(ckr);
        st.bootstrapPriv = null;
        st.dhRemote = pubOnly(h.dh); st.dhRemoteId = rid; st.nr = 0;
        st.cks = null; // force a sending step on next encrypt (PCS healing)
      } catch (e) { return null; }
    }
    if (!st.ckr) return null;
    if (h.n < st.nr) return null;                 // replay / already consumed
    if (h.n - st.nr > MAX_GAP) return null;
    try { await skipKeys(st, st.dhRemoteId, h.n); } catch (e) { return null; }
    const [next, mk] = await kdfCK(unb64(st.ckr));
    st.ckr = b64(next); st.nr = h.n + 1;
    const pt = await aesDecrypt(mk, env.ct, env.iv, adFor(adBase, h));
    if (pt !== null && st.role === "init") st.pendingInit = null;
    return pt;
  }

  // ---------- wire format ----------
  const WIRE_PREFIX = "V2.";
  function envelopeToWire(env) { return WIRE_PREFIX + b64(enc.encode(JSON.stringify(env))); }
  function isRatchetWire(s) { return typeof s === "string" && s.startsWith(WIRE_PREFIX); }
  function wireToEnvelope(s) {
    if (!isRatchetWire(s)) return null;
    try { const env = JSON.parse(dec.decode(unb64(s.slice(WIRE_PREFIX.length)))); return env && env.v === 2 ? env : null; }
    catch (e) { return null; }
  }

  g.VaultRatchet = {
    generateSigningKeys, signBundle, verifyBundle, safetyNumber,
    sessionInitInitiator, sessionInitResponder,
    ratchetEncrypt, ratchetDecrypt,
    envelopeToWire, wireToEnvelope, isRatchetWire, genECDH,
  };
})(typeof window !== "undefined" ? window : globalThis);
