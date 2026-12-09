// CryptedChat client crypto — ECDH P-256 + HKDF + AES-256-GCM.
// Private keys are generated and kept ONLY on the device (localStorage).
// The server never sees plaintext or private/shared keys.
(function (g) {
  const subtle = g.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  // Chunked base64 (2026-11-26): a naive spread of the whole buffer into
  // String.fromCharCode overflows the call stack on voice-note-sized
  // payloads (~400 KB ciphertext). Output is identical for every input.
  const b64 = (buf) => {
    const u = new Uint8Array(buf); let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;

  async function generateIdentityKeys() {
    const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
    const pub = await subtle.exportKey("jwk", kp.publicKey);
    const priv = await subtle.exportKey("jwk", kp.privateKey);
    return { pub, priv };
  }
  async function fingerprintOf(pubJwk) {
    const raw = JSON.stringify({ kty: pubJwk.kty, crv: pubJwk.crv, x: pubJwk.x, y: pubJwk.y });
    const h = await subtle.digest("SHA-256", enc.encode(raw));
    const hex = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    return hex.match(/.{1,4}/g).slice(0, 12).join("-");
  }
  async function importPub(jwk) {
    return subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
  }
  async function importPriv(jwk) {
    return subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  }
  async function sharedKey(myPrivJwk, peerPubJwk) {
    const priv = await importPriv(myPrivJwk);
    const pub = await importPub(peerPubJwk);
    const bits = await subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
    const hkdfKey = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode("sahjony-vault-v1"), info: enc.encode("peer-channel") },
      hkdfKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function soloKey(fingerprint, channelId) {
    // LEGACY (v1) agent-channel key: PBKDF2 over the operator's fingerprint.
    // Kept ONLY as a decrypt fallback for messages sealed before the
    // 2026-11-25 hardening. Weakness (documented in security/THREAT-MODEL.md):
    // the fingerprint is public (it is the invite), so anyone who knows it
    // could derive this key. New messages use soloKeyV2 below.
    const base = await subtle.importKey("raw", enc.encode(fingerprint), "PBKDF2", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "PBKDF2", salt: enc.encode("sahjony-vault:" + channelId), iterations: 100000, hash: "SHA-256" },
      base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  async function soloKeyV2(privJwk, channelId) {
    // Agent-channel key v2 (2026-11-25 hardening): HKDF-SHA256 over the
    // identity PRIVATE key scalar (JWK "d", base64url). Only the device that
    // holds the private key can derive it — the public fingerprint no longer
    // suffices. Two identities that somehow shared a fingerprint but hold
    // different private keys get different keys.
    if (!privJwk || !privJwk.d) throw new Error("soloKeyV2 needs the private key");
    const d = Uint8Array.from(atob(privJwk.d.replace(/-/g, "+").replace(/_/g, "/")
      .padEnd(Math.ceil(privJwk.d.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
    const hkdfKey = await subtle.importKey("raw", d, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode("sahjony-vault-v2"), info: enc.encode("agent-channel:" + channelId) },
      hkdfKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  // ---- Guest rooms: a single symmetric room key, generated in the browser.
  // It travels ONLY inside the share link's URL fragment (#...), which the
  // browser never sends to the server — the server can never read the room.
  const b64url = (buf) => b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unb64url = (s) => {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return unb64(s);
  };
  async function generateRoomKey() {
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const raw = await subtle.exportKey("raw", key);
    return { key, keyB64: b64url(raw) };
  }
  async function importRoomKey(keyB64) {
    try {
      return await subtle.importKey("raw", unb64url(keyB64), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    } catch (e) { return null; }
  }
  // ---- Sealed sender envelope (2026-11-26, Phase 1) ----
  // The sender handle moves INSIDE the encrypted payload: before sealing,
  // the plaintext is wrapped as SEALED_PREFIX + JSON {v:1, from, body}.
  // The server stores no sender; the recipient unwraps after decrypt and
  // checks `from` (for legacy channels: it must be a channel participant;
  // the shared channel key is the authentication, as documented). A
  // plaintext WITHOUT the prefix is a pre-migration legacy message and
  // must be rendered exactly as before — unwrapSealed returns null for
  // it, and callers fall back to the raw text.
  const SEALED_PREFIX = "CCSEALED1\n";
  function wrapSealed(plaintext, from) {
    return SEALED_PREFIX + JSON.stringify({ v: 1, from, body: plaintext });
  }
  function unwrapSealed(pt) {
    if (typeof pt !== "string" || pt.indexOf(SEALED_PREFIX) !== 0) return null;
    try {
      const o = JSON.parse(pt.slice(SEALED_PREFIX.length));
      if (o && o.v === 1 && typeof o.from === "string" && typeof o.body === "string")
        return { from: o.from, body: o.body };
    } catch (e) {}
    return { invalid: true };
  }
  async function encryptText(key, plaintext) {
    const iv = g.crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(plaintext));
    return { ciphertext: b64(ct), iv: b64(iv) };
  }
  async function decryptText(key, ciphertext, iv) {
    try {
      const pt = await subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(unb64(iv)) }, key, unb64(ciphertext));
      return dec.decode(pt);
    } catch (e) { return null; }
  }
  g.VaultCrypto = { generateIdentityKeys, fingerprintOf, sharedKey, soloKey, soloKeyV2, encryptText, decryptText, generateRoomKey, importRoomKey, wrapSealed, unwrapSealed, SEALED_PREFIX };
})(typeof window !== "undefined" ? window : globalThis);
