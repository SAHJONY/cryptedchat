// CryptedChat groups.js — Sender Keys group encryption (GAP Phase 2).
//
// DESIGN (Signal-style Sender Keys, adapted to this relay):
//   * Each member of a group holds ONE sending chain per group: a
//     symmetric chain key advanced with the SAME KDF_CK constants as the
//     1:1 Double Ratchet (MK = HMAC(CK, 0x01), CK' = HMAC(CK, 0x02)),
//     plus an ECDSA P-256 signing keypair that identifies the chain.
//   * The chain DISTRIBUTION {chainId, chain key, current index,
//     signing public key, from} is sent to every other member over
//     their existing PAIRWISE channel (ratcheted when a session exists,
//     legacy pairwise otherwise) as a CONTROL envelope — plaintext
//     prefix CONTROL_PREFIX + JSON — which clients consume silently and
//     never render as a chat message. It still rides the messages API
//     as ordinary pairwise ciphertext; the server learns nothing new.
//   * A group message is AES-256-GCM under the per-message key stepped
//     from the sender's chain. The wire envelope is
//     "VG1." + base64(JSON {g:1, chainId, index, from, ct, iv, sig}).
//     `sig` is an ECDSA-SHA256 signature by the chain's signing key
//     over the canonical string binding group id, chainId, index,
//     from, ct and iv — so authorship inside the group is
//     cryptographically attributable to the member who distributed
//     that chain, and a forged `from` (or a signature transplanted
//     from another message) fails verification on every recipient.
//     The GCM associated data binds group id + chainId + index.
//   * RECEIVING state is keyed by chainId. A distribution for a member
//     REPLACES that member's previous chain: messages on a replaced
//     (rotated-away) chain are rejected, which is what makes rotation
//     on membership change meaningful. Skipped keys are bounded
//     exactly like the 1:1 ratchet (max gap 1000, max 2000 stored).
//   * ROTATION (client policy, enforced by the app + checked here):
//     a member re-creates and re-distributes their chain when
//     (a) any membership change occurs, (b) they have sent 500
//     messages on the chain, or (c) 7 days have passed since the
//     chain was created. chainNeedsRotation() implements (b)/(c);
//     the app drives (a) from roster diffs.
//   * HONEST TRADEOFF (stated on /security): Sender Keys give
//     per-chain forward secrecy WITHOUT a per-message DH step, so
//     there is no per-message post-compromise healing inside a chain
//     the way the 1:1 Double Ratchet has. Any member can read the
//     group history their held keys cover — including, for a removed
//     member, everything from BEFORE their removal. Post-removal
//     messages are protected by rotation + server-side token
//     revocation, never by pretending the past is unreadable.
(function (g) {
  const subtle = g.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const MAX_GAP = 1000;          // same bound as the 1:1 ratchet
  const MAX_SKIPPED = 2000;      // same bound as the 1:1 ratchet
  const ROTATE_AFTER_SENT = 500; // rotation trigger (b)
  const ROTATE_AFTER_MS = 7 * 24 * 3600 * 1000; // rotation trigger (c)
  const CONTROL_PREFIX = "CCGRPCTL1\n";
  const WIRE_PREFIX = "VG1.";
  const SIG_LABEL = "CCGRP1";

  // ---------- byte helpers (same shapes as ratchet.js) ----------
  function b64(buf) {
    const u = new Uint8Array(buf); let s = "";
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function unb64(s) { return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); }
  function concat(...arrs) {
    let n = 0; for (const a of arrs) n += a.length;
    const out = new Uint8Array(n); let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  const pubOnly = (jwk) => ({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y });
  function randHex(n) {
    const u = g.crypto.getRandomValues(new Uint8Array(n));
    return [...u].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  // ---------- primitives ----------
  async function hmac(keyBytes, data) {
    const key = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", key, data));
  }
  // KDF_CK — identical constants to ratchet.js: MK = HMAC(CK,0x01),
  // CK' = HMAC(CK,0x02). Returns [nextCk, messageKey].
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
  async function signBytes(signPrivJwk, bytes) {
    const priv = await subtle.importKey("jwk", signPrivJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, bytes);
    return b64(sig);
  }
  async function verifyBytes(signPubJwk, sigB64, bytes) {
    try {
      const pub = await subtle.importKey("jwk", signPubJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
      return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64(sigB64), bytes);
    } catch (e) { return false; }
  }
  const adFor = (groupId, chainId, index) => "cc-group-v1|" + groupId + "|" + chainId + "|" + index;
  const sigFor = (groupId, env) => enc.encode(
    SIG_LABEL + "|" + groupId + "|" + env.chainId + "|" + env.index + "|" + env.from + "|" + env.ct + "|" + env.iv);

  // ---------- sending chains ----------
  async function newChain() {
    const kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    return {
      chainId: randHex(8),
      ck: b64(g.crypto.getRandomValues(new Uint8Array(32))),
      index: 0,               // next message index on this chain
      sent: 0,                // messages sent (rotation counter)
      createdAt: Date.now(),  // rotation clock
      signPub: pubOnly(await subtle.exportKey("jwk", kp.publicKey)),
      signPriv: await subtle.exportKey("jwk", kp.privateKey),
    };
  }
  function chainNeedsRotation(chain, nowMs) {
    if (!chain) return true;
    if (chain.sent >= ROTATE_AFTER_SENT) return true;
    if ((nowMs || Date.now()) - (chain.createdAt || 0) >= ROTATE_AFTER_MS) return true;
    return false;
  }

  // ---------- distributions (control envelopes over pairwise channels) ----------
  function distributionPlaintext(chain, groupId, from) {
    return CONTROL_PREFIX + JSON.stringify({
      t: "grpdist", v: 1, group: groupId, from,
      chainId: chain.chainId, ck: chain.ck, index: chain.index,
      signPub: chain.signPub, createdAt: chain.createdAt,
    });
  }
  function isControl(pt) { return typeof pt === "string" && pt.indexOf(CONTROL_PREFIX) === 0; }
  function parseDistribution(pt) {
    if (!isControl(pt)) return null;
    try {
      const o = JSON.parse(pt.slice(CONTROL_PREFIX.length));
      if (o && o.t === "grpdist" && o.v === 1 && typeof o.group === "string" &&
          typeof o.from === "string" && typeof o.chainId === "string" &&
          typeof o.ck === "string" && Number.isInteger(o.index) && o.index >= 0 &&
          o.signPub && typeof o.signPub.x === "string")
        return o;
    } catch (e) {}
    return null;
  }

  // ---------- receiving state ----------
  // state = { recv: { chainId: {from, ck, next, signPub, skipped:{}} },
  //           byMember: { handle: chainId } }
  function newRecvState() { return { recv: {}, byMember: {} }; }
  // Register a distribution. A NEW chainId for a member REPLACES their
  // old chain (the old chain's entry is deleted, so late messages on
  // it are rejected). Returns true when the member's chain changed.
  function registerDistribution(state, dist) {
    const prev = state.byMember[dist.from];
    if (prev === dist.chainId && state.recv[dist.chainId]) return false;
    if (prev && state.recv[prev]) delete state.recv[prev];
    state.recv[dist.chainId] = {
      from: dist.from, ck: dist.ck, next: dist.index,
      signPub: dist.signPub, skipped: {},
    };
    state.byMember[dist.from] = dist.chainId;
    return true;
  }
  // Drop a member's chain entirely (they were removed from the group):
  // their messages — old chain included — stop verifying here.
  function dropMember(state, handle) {
    const cid = state.byMember[handle];
    if (cid && state.recv[cid]) delete state.recv[cid];
    delete state.byMember[handle];
  }

  // ---------- group messages ----------
  async function groupEncrypt(chain, groupId, from, plaintext) {
    const index = chain.index;
    const [next, mk] = await kdfCK(unb64(chain.ck));
    chain.ck = b64(next); chain.index = index + 1; chain.sent = (chain.sent || 0) + 1;
    const { ct, iv } = await aesEncrypt(mk, plaintext, adFor(groupId, chain.chainId, index));
    const env = { g: 1, chainId: chain.chainId, index, from, ct, iv, sig: null };
    env.sig = await signBytes(chain.signPriv, sigFor(groupId, env));
    return env;
  }
  function envelopeToWire(env) { return WIRE_PREFIX + b64(enc.encode(JSON.stringify(env))); }
  function isGroupWire(s) { return typeof s === "string" && s.startsWith(WIRE_PREFIX); }
  function wireToEnvelope(s) {
    if (!isGroupWire(s)) return null;
    try {
      const env = JSON.parse(dec.decode(unb64(s.slice(WIRE_PREFIX.length))));
      return env && env.g === 1 && typeof env.chainId === "string" &&
        Number.isInteger(env.index) && typeof env.from === "string" &&
        typeof env.ct === "string" && typeof env.iv === "string" &&
        typeof env.sig === "string" ? env : null;
    } catch (e) { return null; }
  }
  function storeSkipped(st, n, mkBytes) {
    st.skipped[String(n)] = b64(mkBytes);
    const keys = Object.keys(st.skipped);
    while (keys.length > MAX_SKIPPED) { const k = keys.shift(); delete st.skipped[k]; }
  }
  // Decrypt + verify one group envelope against the receiving state.
  // Works on a CLONE of the chain entry and commits only on full
  // success (signature AND GCM), exactly like the 1:1 ratchet: a
  // forged or tampered message burns no chain state. Returns
  // {from, body} or null.
  async function groupDecrypt(state, env, groupId) {
    const st = state.recv[env.chainId];
    if (!st) return null;                              // unknown / rotated-away / removed member's chain
    if (env.from !== st.from) return null;             // chain is bound to the member who distributed it
    if (!(await verifyBytes(st.signPub, env.sig, sigFor(groupId, env)))) return null;
    const work = JSON.parse(JSON.stringify(st));
    let mk = null;
    if (env.index < work.next) {
      const sk = work.skipped[String(env.index)];
      if (!sk) return null;                            // replay / already consumed
      mk = unb64(sk); delete work.skipped[String(env.index)];
    } else {
      if (env.index - work.next > MAX_GAP) return null;
      let ck = unb64(work.ck);
      while (work.next < env.index) {
        const [nx, m] = await kdfCK(ck); ck = nx;
        storeSkipped(work, work.next, m); work.next++;
      }
      const [nx, m] = await kdfCK(ck);
      work.ck = b64(nx); work.next = env.index + 1; mk = m;
    }
    const pt = await aesDecrypt(mk, env.ct, env.iv, adFor(groupId, env.chainId, env.index));
    if (pt === null) return null;
    state.recv[env.chainId] = work;
    return { from: st.from, body: pt };
  }

  g.VaultGroups = {
    CONTROL_PREFIX, WIRE_PREFIX, ROTATE_AFTER_SENT, ROTATE_AFTER_MS,
    newChain, chainNeedsRotation,
    distributionPlaintext, isControl, parseDistribution,
    newRecvState, registerDistribution, dropMember,
    groupEncrypt, groupDecrypt, envelopeToWire, wireToEnvelope, isGroupWire,
  };
})(typeof window !== "undefined" ? window : globalThis);
