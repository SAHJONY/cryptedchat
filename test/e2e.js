// End-to-end verification of CryptedChat from two independent crypto contexts
// (simulating two separate devices/browsers) against a live base URL.
// Usage: node e2e.js <baseURL> <tag>
require("../public/crypto.js");
const VC = globalThis.VaultCrypto;
const base = process.argv[2];
const tag = process.argv[3] || "t" + Date.now().toString(36);
const A = "@op-" + tag, B = "@peer-" + tag, X = "@outsider-" + tag;
let fails = 0;
const check = (name, cond, extra="") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };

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
  const r = await api("/api/identities", "POST", { handle, fingerprint: fp, publicKey: keys.pub });
  return { handle, fp, pub: keys.pub, priv: keys.priv };
}
(async () => {
  const a = await makeIdentity(A), b = await makeIdentity(B), x = await makeIdentity(X);
  check("two anonymous identities created (+ outsider)", true, A + " / " + B);

  const wrong = await api("/api/contacts", "POST", { owner: A, contactHandle: B, fingerprint: "0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000" }, true);
  check("wrong fingerprint rejected", wrong.status === 400 && /Fingerprint mismatch/.test(wrong.d.error || ""), wrong.d.error || "");

  const okc = await api("/api/contacts", "POST", { owner: A, contactHandle: B, fingerprint: b.fp });
  check("correct fingerprint contact verified", okc.d.verified === true);
  await api("/api/contacts", "POST", { owner: B, contactHandle: A, fingerprint: a.fp });

  const c1 = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
  const c2 = await api("/api/conversations", "POST", { a: B, b: A, kind: "peer" });
  check("direct channel deduped both directions", c1.d.id === c2.d.id, c1.d.id);
  const cid = c1.d.id;

  const marker = "VAULT-P2P-" + tag + ": sealed hello from device A";
  const keyA = await VC.sharedKey(a.priv, b.pub);
  const sealed = await VC.encryptText(keyA, marker);
  check("server-bound payload is ciphertext only", !sealed.ciphertext.includes(marker) && sealed.ciphertext.length > 20);
  await postMsg(cid, A, sealed.ciphertext, sealed.iv);

  const inboxB = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(B));
  const m = inboxB.d.messages[inboxB.d.messages.length - 1];
  check("recipient fetched ciphertext from server", m && m.ciphertext === sealed.ciphertext && !JSON.stringify(m).includes(marker));
  const keyB = await VC.sharedKey(b.priv, a.pub);
  const plainB = await VC.decryptText(keyB, m.ciphertext, m.iv);
  check("recipient decrypted with THEIR OWN private key", plainB === marker, JSON.stringify(plainB));

  const reply = "VAULT-P2P-" + tag + ": reply from device B";
  const sealedR = await VC.encryptText(keyB, reply);
  await postMsg(cid, B, sealedR.ciphertext, sealedR.iv);
  const inboxA = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(A));
  const mR = inboxA.d.messages[inboxA.d.messages.length - 1];
  const plainA = await VC.decryptText(keyA, mR.ciphertext, mR.iv);
  check("return message decrypted by A", plainA === reply);

  const outPost = await api("/api/messages", "POST", { conversationId: cid, token: "f".repeat(64), ciphertext: sealed.ciphertext, iv: sealed.iv }, true);
  check("outsider cannot post in channel", outPost.status === 403, outPost.d.error || "");
  const outRead = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(X), "GET", null, true);
  check("outsider cannot read channel", outRead.status === 403, outRead.d.error || "");

  const keyX = await VC.sharedKey(x.priv, a.pub);
  const plainX = await VC.decryptText(keyX, m.ciphertext, m.iv);
  check("outsider key cannot decrypt the message", plainX === null);

  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error("ERROR", e.message); process.exit(2); });
