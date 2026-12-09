// Paywall verification for CryptedChat against a live base URL.
// Usage: VAULT_ADMIN_KEY=<key> node paywall.js <baseURL> <tag>
// The admin key is read from the environment only — never printed.
// Crypto (payment provider) checks run when VAULT_PAY_API_BASE is set in the
// environment AND the vault server under test was started with the same
// VAULT_PAY_API_BASE pointing at a stub:  node test/mock-pay.js 8799 &
// (the stub's /__set control flips link statuses to simulate settlement).
require("../public/crypto.js");
const VC = globalThis.VaultCrypto;
const base = process.argv[2];
const tag = process.argv[3] || "pw" + Date.now().toString(36);
const ADMIN = process.env.VAULT_ADMIN_KEY || "";
const A = "@biz-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };

async function api(path, method, body, headers) {
  const r = await fetch(base + path, { method, headers: { "Content-Type": "application/json", ...(headers || {}) }, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  return { status: r.status, d };
}

async function getToken(cid, handle) {
  const t = await api("/api/conversations/token", "POST", { conversationId: cid, participant: handle });
  if (!t.d.postingToken) throw new Error("no posting token for " + handle + " (HTTP " + t.status + ")");
  return t.d.postingToken;
}
async function postMsg(cid, handle) {
  const tok = await getToken(cid, handle);
  return api("/api/messages", "POST", { conversationId: cid, token: tok, ciphertext: "Y2lwaGVydGV4dA==", iv: "aXY=" });
}
(async () => {
  if (!ADMIN) { console.error("VAULT_ADMIN_KEY env required"); process.exit(2); }
  const keys = await VC.generateIdentityKeys();
  const fp = await VC.fingerprintOf(keys.pub);
  let r = await api("/api/identities", "POST", { handle: A, fingerprint: fp, publicKey: keys.pub });
  check("test identity created", r.status === 201, A);

  r = await api("/api/plan?handle=" + encodeURIComponent(A), "GET");
  check("starts on Personal (1 agent)", r.d.plan === "personal" && r.d.agent_limit === 1, JSON.stringify(r.d.plan));
  check("new identity is in its 7-day trial (not locked, not grandfathered)",
    r.d.in_trial === true && r.d.read_only === false && r.d.grandfathered === false && r.d.trial_days_left >= 6,
    "trial_days_left=" + r.d.trial_days_left);

  r = await api("/api/conversations", "POST", { a: A, b: "commander-1", kind: "agent" });
  check("free agent deploy #1 works", r.status === 201 || r.status === 200);
  r = await api("/api/conversations", "POST", { a: A, b: "commander-1", kind: "agent" });
  check("re-opening existing agent channel still works (grandfathered)", r.status === 200);
  r = await api("/api/conversations", "POST", { a: A, b: "sentinel-1", kind: "agent" });
  check("agent deploy #2 gated with paywall (402)", r.status === 402 && r.d.paywall === true, r.d.error || "");

  r = await api("/api/audit?handle=" + encodeURIComponent(A), "GET");
  check("audit view gated on Personal (402)", r.status === 402 && r.d.paywall === true);
  r = await api("/api/agents/custom", "POST", { owner: A, name: "TestBot", description: "x" });
  check("custom agent gated on Personal (402)", r.status === 402 && r.d.paywall === true);

  r = await api("/api/upgrades", "POST", { handle: A, plan: "business" });
  check("upgrade request created pending", r.status === 201 && r.d.request.status === "pending" && r.d.request.amount === 99);
  check("payment instructions shown (Zelle + Cash App, no card charge)",
    /Zelle/.test(r.d.payment.zelle || "") && /Cash App/.test(r.d.payment.cashapp || "") && /no auto-billing/i.test(r.d.payment.note || ""));

  r = await api("/api/plan?handle=" + encodeURIComponent(A), "GET");
  check("request visible as pending on plan", (r.d.pending_requests || []).length === 1 && r.d.plan === "personal");

  r = await api("/api/admin/requests", "GET", null, { "X-Admin-Key": "wrong-key" });
  check("admin list rejects bad key (403)", r.status === 403);
  r = await api("/api/admin/requests", "GET", null, { "X-Admin-Key": ADMIN });
  check("admin sees the pending request", r.status === 200 && (r.d.requests || []).some(x => x.handle === A && x.status === "pending"));

  r = await api("/api/admin/activate", "POST", { handle: A }, { "X-Admin-Key": ADMIN });
  check("admin activation succeeds", r.status === 200 && r.d.plan.plan === "business", JSON.stringify(r.d.plan && r.d.plan.plan));

  r = await api("/api/plan?handle=" + encodeURIComponent(A), "GET");
  check("plan is now Business ($99, 3 agents, 10 seats)", r.d.plan === "business" && r.d.agent_limit === 3 && r.d.seats === 10 && !!r.d.period_end);

  r = await api("/api/conversations", "POST", { a: A, b: "sentinel-1", kind: "agent" });
  check("previously gated deploy now works", r.status === 201 || r.status === 200);

  r = await api("/api/audit?handle=" + encodeURIComponent(A), "GET");
  check("audit view unlocked on Business", r.status === 200 && Array.isArray(r.d.events));
  r = await api("/api/audit/export?handle=" + encodeURIComponent(A), "GET");
  check("audit EXPORT still gated on Business (402, needs Pro)", r.status === 402 && r.d.paywall === true);

  // ---- Personal PAID $9.99 + 7-day trial + read-only lock + grandfathering ----
  r = await api("/api/plans", "GET");
  const personal = (r.d.plans || []).find(p => p.key === "personal");
  check("/api/plans shows Personal at $9.99/mo (no longer free)", !!personal && personal.price === 9.99 && r.d.trial_days === 7,
    personal ? "$" + personal.price : "missing");

  async function makeId(handle) {
    const k = await VC.generateIdentityKeys();
    const f = await VC.fingerprintOf(k.pub);
    const rr = await api("/api/identities", "POST", { handle, fingerprint: f, publicKey: k.pub });
    if (rr.status !== 201) throw new Error("makeId " + handle + " -> " + rr.status);
    return { handle, fp: f };
  }
  const TEST_DB = process.env.VAULT_TEST_DB || "";
  const CUTOFF = parseFloat(process.env.VAULT_PERSONAL_CUTOFF || "0");
  if (TEST_DB && CUTOFF > 0) {
    const { execFileSync } = require("child_process");
    const backdate = (handle, ts) => execFileSync("python3", ["-c",
      "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE identities SET created_at=? WHERE handle=?',(float(sys.argv[2]),sys.argv[3])); c.commit()",
      TEST_DB, String(ts), handle]);
    const nowS = Date.now() / 1000;
    const P = "@post-" + tag, Q = "@peer2-" + tag, G = "@grand-" + tag;
    await makeId(P); await makeId(Q);
    r = await api("/api/conversations", "POST", { a: P, b: Q, kind: "peer" });
    const pqCid = r.d.id;
    check("in-trial identity can open a peer channel", (r.status === 201 || r.status === 200) && !!pqCid);
    r = await postMsg(pqCid, Q);
    check("in-trial peer can send", r.status === 201);

    backdate(P, nowS - 8 * 86400); // trial (7d) now over, no paid plan
    r = await api("/api/plan?handle=" + encodeURIComponent(P), "GET");
    check("post-trial unpaid identity is read-only", r.d.read_only === true && r.d.in_trial === false && r.d.plan === "personal",
      "read_only=" + r.d.read_only);
    r = await postMsg(pqCid, P);
    check("post-trial SEND blocked with 402 paywall", r.status === 402 && r.d.paywall === true && r.d.read_only === true, r.d.error || "");
    r = await api("/api/messages?conversationId=" + pqCid + "&participant=" + encodeURIComponent(P), "GET");
    check("post-trial READ still works (data intact)", r.status === 200 && (r.d.messages || []).length >= 1);
    r = await api("/api/conversations", "POST", { a: P, b: A, kind: "peer" });
    check("post-trial channel creation blocked (402)", r.status === 402 && r.d.paywall === true);
    r = await api("/api/conversations", "POST", { a: P, b: "oracle-1", kind: "agent" });
    check("post-trial agent deploy blocked (402)", r.status === 402 && r.d.paywall === true);

    r = await api("/api/upgrades", "POST", { handle: P, plan: "personal" });
    check("Personal plan request created ($9.99 pending)", r.status === 201 && r.d.request.plan === "personal" && r.d.request.amount === 9.99 && r.d.request.status === "pending",
      JSON.stringify(r.d.request || {}));
    r = await api("/api/admin/activate", "POST", { handle: P }, { "X-Admin-Key": ADMIN });
    check("admin activation of paid Personal lifts the lock", r.status === 200 && r.d.plan.read_only === false && r.d.plan.status === "active" && r.d.plan.paid_personal === true,
      JSON.stringify(r.d.plan && { ro: r.d.plan.read_only, st: r.d.plan.status }));
    r = await api("/api/plan?handle=" + encodeURIComponent(P), "GET");
    check("paid Personal runs a 30-day period", !!r.d.period_end && r.d.period_end > nowS + 25 * 86400 && r.d.period_end < nowS + 32 * 86400);
    r = await postMsg(pqCid, P);
    check("paid Personal can send again", r.status === 201);

    await makeId(G);
    backdate(G, CUTOFF - 86400); // created BEFORE the paid-Personal cutoff
    r = await api("/api/plan?handle=" + encodeURIComponent(G), "GET");
    check("pre-cutoff identity is grandfathered (no trial, no lock)", r.d.grandfathered === true && r.d.read_only === false && r.d.in_trial === false);
    r = await api("/api/conversations", "POST", { a: G, b: Q, kind: "peer" });
    const gCid = r.d.id;
    r = await postMsg(gCid, G);
    check("grandfathered identity can still send for free", r.status === 201);
  } else {
    console.log("SKIP  trial/lock/grandfather DB checks (set VAULT_TEST_DB + VAULT_PERSONAL_CUTOFF to run them)");
  }

  // ---- Crypto payments via payment provider ----
  const PAYBASE = process.env.VAULT_PAY_API_BASE || "";
  if (PAYBASE) {
    const crypto = require("crypto");
    const payApi = async (path, method, body) => {
      const rr = await fetch(PAYBASE + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
      return { status: rr.status, d: await rr.json().catch(() => ({})) };
    };
    r = await api("/api/plans", "GET");
    check("/api/plans payment block includes crypto (provider, enabled, USDT/TRON rail)",
      !!(r.d.payment && r.d.payment.crypto && r.d.payment.crypto.enabled === true &&
         r.d.payment.crypto.provider === (process.env.VAULT_PAY_PROVIDER_NAME || "Crypto payment provider") &&
         (r.d.payment.crypto.rails || []).some(x => x.rail === "usdt_trc20" && x.token === "USDT")),
      JSON.stringify((r.d.payment || {}).crypto || {}));

    const C = "@crypto-" + tag;
    await makeId(C);
    r = await api("/api/upgrades", "POST", { handle: C, plan: "personal", method: "crypto", rail: "usdt_trc20" });
    check("crypto upgrade request created with a PAY link (mainnet)",
      r.status === 201 && r.d.request.pay_method === "crypto" && !!r.d.request.pay_link_id &&
      r.d.request.pay_status === "awaiting_payment" && /pagar\//.test(r.d.request.pay_url || "") &&
      r.d.request.amount === 9.99, JSON.stringify(r.d.request || r.d));
    const linkId = r.d.request.pay_link_id, reqId = r.d.request.id;

    r = await api("/api/plan?handle=" + encodeURIComponent(C), "GET");
    check("pending crypto request carries link + pay_url on the plan view",
      (r.d.pending_requests || []).some(x => x.pay_link_id === linkId && !!x.pay_url && x.pay_status === "awaiting_payment"));

    r = await api("/api/admin/requests", "GET", null, { "X-Admin-Key": ADMIN });
    const adm = (r.d.requests || []).find(x => x.id === reqId);
    check("admin sees crypto request (PAY ref fields, secret NEVER exposed)",
      !!adm && adm.pay_method === "crypto" && adm.pay_link_id === linkId && !("pay_secret" in adm) && adm.pay_status === "awaiting_payment");

    r = await api("/api/admin/activate", "POST", { handle: C }, { "X-Admin-Key": ADMIN });
    check("activation BLOCKED while PAY status is unpaid (409)", r.status === 409 && !!r.d.pay_status, r.d.error || "");

    // Webhook: bad signature must change nothing; good signature marks PAID.
    const evt = JSON.stringify({ event: "payment.settled", linkId, orderRef: "CC-TEST", paymentRef: "SP-MOCK-1", business: "CryptedChat", amount: 9.99, fee: 0.39, currency: "USD", token: "USDT", network: "mainnet", txid: "mocktxid123", settledAt: new Date().toISOString() });
    const badSig = crypto.createHmac("sha256", "wrong-secret").update(evt).digest("hex");
    let wr = await fetch(base + "/api/pay/webhook", { method: "POST", headers: { "Content-Type": "application/json", "X-Payment-Signature": badSig, "X-Payment-Event": "payment.settled" }, body: evt });
    check("webhook with BAD HMAC signature rejected (403)", wr.status === 403);
    r = await api("/api/admin/requests", "GET", null, { "X-Admin-Key": ADMIN });
    check("bad webhook changed nothing (still awaiting_payment)",
      ((r.d.requests || []).find(x => x.id === reqId) || {}).pay_status === "awaiting_payment");
    const goodSig = crypto.createHmac("sha256", "mocksecret-" + linkId).update(evt).digest("hex");
    wr = await fetch(base + "/api/pay/webhook", { method: "POST", headers: { "Content-Type": "application/json", "X-Payment-Signature": goodSig, "X-Payment-Event": "payment.settled" }, body: evt });
    check("webhook with VALID HMAC accepted (200)", wr.status === 200);
    r = await api("/api/admin/requests", "GET", null, { "X-Admin-Key": ADMIN });
    const adm2 = (r.d.requests || []).find(x => x.id === reqId);
    check("settled webhook marked request PAID with PAY ref + txid",
      !!adm2 && adm2.pay_status === "paid" && adm2.pay_ref === "SP-MOCK-1" && adm2.pay_txid === "mocktxid123");

    r = await api("/api/admin/activate", "POST", { handle: C }, { "X-Admin-Key": ADMIN });
    check("founder activation succeeds once PAY reports PAID", r.status === 200 && r.d.plan.plan === "personal" && r.d.plan.paid_personal === true,
      JSON.stringify(r.d.plan && r.d.plan.plan));

    // Status-poll path (no webhook): flip the stub link, use check-pay.
    const D = "@crypto2-" + tag;
    await makeId(D);
    r = await api("/api/upgrades", "POST", { handle: D, plan: "business", method: "crypto" });
    const link2 = r.d.request.pay_link_id, req2 = r.d.request.id;
    check("second crypto request created (Business $99, default rail)", r.status === 201 && !!link2 && r.d.request.amount === 99);
    r = await api("/api/admin/check-pay", "POST", { request_id: req2 }, { "X-Admin-Key": ADMIN });
    check("check-pay reports awaiting_payment before settlement", r.status === 200 && r.d.pay_status === "awaiting_payment");
    await payApi("/__set", "POST", { id: link2, status: "paid", paymentRef: "SP-MOCK-2" });
    r = await api("/api/admin/check-pay", "POST", { request_id: req2 }, { "X-Admin-Key": ADMIN });
    check("check-pay polls PAY and marks PAID (SP-MOCK-2)", r.status === 200 && r.d.pay_status === "paid" && r.d.pay_ref === "SP-MOCK-2");
    r = await api("/api/admin/activate", "POST", { handle: D }, { "X-Admin-Key": ADMIN });
    check("activation after poll-paid succeeds (Business)", r.status === 200 && r.d.plan.plan === "business");
  } else {
    console.log("SKIP  crypto (payment provider) checks (set VAULT_PAY_API_BASE + run test/mock-pay.js to run them)");
  }

  console.log(fails === 0 ? "ALL PAYWALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error("ERROR", e.message); process.exit(2); });
