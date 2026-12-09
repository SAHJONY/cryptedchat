// Disappearing texts verification for CryptedChat.
// Requires a TEST instance started with VAULT_ALLOW_SHORT_TTL=1 (and
// VAULT_SWEEP_SECONDS=1) so a 2-second timer can be observed end-to-end;
// production accepts only 0 / 3600 / 86400 / 604800. Optionally set
// VAULT_TEST_DB=<path to the test instance's vault.db> to assert the row
// is physically deleted, not just filtered.
// Checks: timer round-trips and is visible on the conversation; either
// participant may set it; outsiders and agent channels are refused; a
// message sent with a timer carries expires_at ≈ now + timer; it is
// present before expiry and GONE after (API + DB); timer off restores
// permanent messages.
// Usage: VAULT_TEST_DB=/tmp/.../vault.db node test/disappear.js <baseURL> <tag>
require("../public/crypto.js");
const VC = globalThis.VaultCrypto;
const base = process.argv[2];
const tag = (process.argv[3] || "da" + Date.now().toString(36)).toLowerCase();
const A = "@da-" + tag, B = "@db-" + tag, X = "@dx-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
async function getMsgs(cid, as) {
  const r = await api("/api/messages?conversationId=" + cid + "&participant=" + encodeURIComponent(as));
  return r.d.messages;
}

(async () => {
  const a = await makeIdentity(A), b = await makeIdentity(B);
  await makeIdentity(X);
  const keyA = await VC.sharedKey(a.priv, b.pub);
  const conv = await api("/api/conversations", "POST", { a: A, b: B, kind: "peer" });
  const cid = conv.d.id;
  check("conversation starts with the timer off", (conv.d.disappear_seconds || 0) === 0);

  const out = await api("/api/conversations/disappear", "POST", { conversationId: cid, participant: X, seconds: 3600 }, true);
  check("outsider cannot set the timer (403)", out.status === 403);
  const agentConv = await api("/api/conversations", "POST", { a: A, b: "commander-1", kind: "agent" });
  const onAgent = await api("/api/conversations/disappear", "POST", { conversationId: agentConv.d.id, participant: A, seconds: 3600 }, true);
  check("timer refused on agent channels (400)", onAgent.status === 400);
  const badSecs = await api("/api/conversations/disappear", "POST", { conversationId: cid, participant: A, seconds: -5 }, true);
  check("invalid timer value refused (400)", badSecs.status === 400);

  const set1 = await api("/api/conversations/disappear", "POST", { conversationId: cid, participant: A, seconds: 86400 });
  check("participant A sets the timer to 24h", set1.status === 200 && set1.d.disappear_seconds === 86400);
  const list = await api("/api/conversations?participant=" + encodeURIComponent(B));
  const mine = list.d.conversations.find((c) => c.id === cid);
  check("timer round-trips on the conversation (B sees it too)", !!mine && mine.disappear_seconds === 86400);

  const sealed1 = await VC.encryptText(keyA, "KEEP-" + tag);
  const before = Date.now() / 1000;
  const post1 = await postMsg(cid, A, sealed1.ciphertext, sealed1.iv);
  check("message under a timer carries expires_at ≈ send + 24h",
    !!post1.d.expires_at && Math.abs(post1.d.expires_at - (before + 86400)) < 15,
    "expires_at=" + post1.d.expires_at);

  // The OTHER participant may change the timer — to 2s (test-only TTL).
  const set2 = await api("/api/conversations/disappear", "POST", { conversationId: cid, participant: B, seconds: 2 });
  check("participant B can change the timer (2s, test mode)", set2.status === 200 && set2.d.disappear_seconds === 2);
  const sealed2 = await VC.encryptText(keyA, "VANISH-" + tag);
  const post2 = await postMsg(cid, A, sealed2.ciphertext, sealed2.iv);
  check("short-TTL message carries expires_at ≈ send + 2s",
    !!post2.d.expires_at && Math.abs(post2.d.expires_at - (Date.now() / 1000 + 2)) < 3);

  let msgs = await getMsgs(cid, B);
  check("both messages present before expiry", msgs.length === 2 &&
    msgs.some((m) => m.id === post2.d.id && m.expires_at));

  await sleep(3400);
  msgs = await getMsgs(cid, B);
  check("expired message is GONE from the API; the 24h one remains",
    msgs.length === 1 && msgs[0].id === post1.d.id, "remaining=" + msgs.length);

  if (process.env.VAULT_TEST_DB) {
    try {
      const { DatabaseSync } = require("node:sqlite");
      const db = new DatabaseSync(process.env.VAULT_TEST_DB, { readOnly: true });
      const gone = db.prepare("SELECT COUNT(*) AS n FROM messages WHERE id=?").get(post2.d.id).n === 0;
      const kept = db.prepare("SELECT COUNT(*) AS n FROM messages WHERE id=?").get(post1.d.id).n === 1;
      check("expired row is physically DELETED from the DB (not just filtered)", gone && kept);
      db.close();
    } catch (e) { console.log("SKIP  DB assertion (node:sqlite unavailable: " + e.message + ")"); }
  } else {
    console.log("SKIP  DB assertion (VAULT_TEST_DB not set)");
  }

  const set0 = await api("/api/conversations/disappear", "POST", { conversationId: cid, participant: A, seconds: 0 });
  const sealed3 = await VC.encryptText(keyA, "STAYS-" + tag);
  const post3 = await postMsg(cid, A, sealed3.ciphertext, sealed3.iv);
  check("timer off → new message has no expiry", set0.d.disappear_seconds === 0 && post3.d.expires_at === null);
  await sleep(1300);
  msgs = await getMsgs(cid, B);
  check("permanent message persists", msgs.some((m) => m.id === post3.d.id));

  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.message); process.exit(2); });
