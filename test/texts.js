// Encrypted Texts view verification for CryptedChat.
// Runs the app's REAL inline script (extracted from public/index.html) in a
// minimal DOM shim, against a running server (local temp instance or live).
// Party A lives "inside the browser" (the page's own gate -> enter -> Texts
// flows); party B is API-side with a registered hybrid prekey bundle.
// Checks: Texts is the first/default tab; the New-text invite flow verifies a
// contact and lands in the right thread with a ratcheted (PQ) session; the
// Texts list shows the peer conversation with its security-state label;
// agent channels do NOT appear; previews stay "🔒 Encrypted message" until
// this device has decrypted that message in-session (ptCache honesty);
// unread dot/badge are client-side and clear on open.
// Usage: node test/texts.js <baseURL> <tag>
const fs = require("fs");
const vm = require("vm");
const path = require("path");
require("../public/crypto.js");
require("../public/ratchet.js");
require("../public/groups.js"); // Phase 2: the page loads /groups.js the same way (Sender Keys)
const VC = globalThis.VaultCrypto, VR = globalThis.VaultRatchet;
const base = process.argv[2];
const tag = (process.argv[3] || "tx" + Date.now().toString(36)).toLowerCase();
const A = "@ta-" + tag, B = "@tb-" + tag;
let fails = 0;
const check = (name, cond, extra = "") => { console.log((cond ? "PASS" : "FAIL") + "  " + name + (extra ? " — " + extra : "")); if (!cond) fails++; };
const u8b64 = (u) => Buffer.from(u).toString("base64");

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

/* ---------------- minimal DOM / browser shim ---------------- */
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
class El {
  constructor(tagName) {
    this.tagName = (tagName || "div").toUpperCase();
    this.dataset = {}; this.style = {}; this.value = ""; this.disabled = false;
    this._text = null; this._html = null; this._focused = false;
    const set = new Set();
    this.classList = { toggle: (c, on) => { if (on) set.add(c); else set.delete(c); }, add: (c) => set.add(c), remove: (c) => set.delete(c), contains: (c) => set.has(c) };
  }
  set textContent(v) { this._text = String(v); this._html = null; }
  get textContent() { if (this._text !== null) return this._text; return (this._html || "").replace(/<[^>]*>/g, ""); }
  set innerHTML(v) { this._html = String(v); this._text = null; }
  get innerHTML() { if (this._html !== null) return this._html; if (this._text !== null) return esc(this._text); return ""; }
  scrollIntoView() {}
  focus() { this._focused = true; }
  addEventListener() {}
  click() { if (this.onclick) return this.onclick(); }
}
const els = new Map();
const getEl = (id) => { if (!els.has(id)) els.set(id, new El("div")); return els.get(id); };
const tabButtons = ["texts", "workforce", "people", "pricing", "security"].map((t) => { const b = new El("button"); b.dataset.tab = t; return b; });
const storeShim = () => { const m = new Map(); return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; };
const localShim = storeShim();
function def(name, value) { Object.defineProperty(globalThis, name, { value, configurable: true, writable: true }); }
def("window", globalThis);
def("localStorage", localShim);
def("sessionStorage", storeShim());
def("location", { pathname: "/", hash: "", href: "" });
def("navigator", {});
def("confirm", () => true);
def("alert", () => {});
def("document", {
  getElementById: getEl,
  createElement: (t) => new El(t),
  querySelectorAll: (sel) => (sel.includes("data-tab") ? tabButtons : []),
  addEventListener: () => {},
});
const realFetch = globalThis.fetch;
def("fetch", (u, o) => realFetch(typeof u === "string" && u.startsWith("/") ? base + u : u, o));

(async () => {
  const kem = (await import("../public/vendor/mlkem.js")).ml_kem768;
  def("PQKEM", { ready: Promise.resolve(true), ok: true, ml_kem768: kem });

  /* ---- static page checks (served HTML = the real tab bar) ---- */
  const home = await (await realFetch(base + "/")).text();
  const order = ["texts", "workforce", "people", "pricing", "security"].map((t) => home.indexOf('data-tab="' + t + '"'));
  check("tab order is Texts, La Torre, People, Pricing, Security", order.every((v, i) => v >= 0 && (i === 0 || v > order[i - 1])), order.join(","));
  check("Texts is the default tab (marked on, panel visible)", /data-tab="texts" class="on"/.test(home) && /<div id="tab-texts">/.test(home) && !/<div id="tab-texts"[^>]*display:none/.test(home));
  const noScript = home.replace(/<script.*?<\/script>/gs, "");
  check("no inline event-handler attributes (strict CSP)", !/<[^>]*\son\w+\s*=/.test(noScript));

  /* ---- party B: API-side identity + hybrid prekey bundle ---- */
  const bk = await VC.generateIdentityKeys();
  const bfp = await VC.fingerprintOf(bk.pub);
  await api("/api/identities", "POST", { handle: B, fingerprint: bfp, publicKey: bk.pub });
  const bSign = await VR.generateSigningKeys(), bSpk = await VR.genECDH();
  const bPq = kem.keygen();
  const bSig = await VR.signBundle(bSign.priv, bSpk.pub, bPq.publicKey);
  const reg = await api("/api/prekeys", "POST", { handle: B, signingPub: bSign.pub, signedPrekeyPub: bSpk.pub, spkSignature: bSig, pqPub: u8b64(bPq.publicKey), pqSignature: null });
  check("party B created with hybrid bundle registered", reg.status === 201, B);

  /* ---- boot the real app script in the shim ---- */
  const html = fs.readFileSync(path.join(__dirname, "..", "public", "index.html"), "utf8");
  const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]).pop();
  vm.runInThisContext(inline, { filename: "index-inline.js" });
  await new Promise((r) => setTimeout(r, 30)); // initGuest() -> showGate()

  /* ---- party A enters through the page's own gate flow ---- */
  getEl("newHandle").value = A;
  await getEl("btnCreate").onclick();
  check("A entered the app via the gate", getEl("app").style.display === "block", A);
  check("Texts list starts with the teaching empty state", /No texts yet/.test(getEl("textList").innerHTML));

  /* ---- New-text invite flow: verify + open the right thread ---- */
  getEl("textHandle").value = B;
  getEl("textFp").value = bfp;
  await getEl("btnTextInvite").onclick();
  check("invite verified from the Texts tab", /Verified/.test(getEl("textInviteMsg").innerHTML), getEl("textInviteMsg").textContent.slice(0, 60));
  const contacts = await api("/api/contacts?owner=" + encodeURIComponent(A));
  check("contact stored for A", contacts.d.contacts.some((c) => c.handle === B));
  check("thread opened for the right person", getEl("threadCard").style.display === "block" && getEl("threadTitle").textContent === "🔒 " + B, getEl("threadTitle").textContent);
  check("composer focused after New text", getEl("msgBox")._focused === true);
  const sessions = JSON.parse(localShim.getItem("vaultRatchetV2") || "{}");
  const sessKeys = Object.keys(sessions).filter((k) => k.startsWith(A + ":"));
  check("ratchet session established through the UI flow", sessKeys.length === 1 && sessions[sessKeys[0]].pq === true, sessKeys.join(","));

  /* ---- Texts list: peer row + security-state label ---- */
  await globalThis.loadTexts();
  const list1 = getEl("textList").innerHTML;
  check("peer conversation appears in Texts list", list1.includes(B), "");
  check("security-state label renders for the ratcheted channel", list1.includes("Ratchet v2") && list1.includes("PQ on"), "");
  check("contact picker offers B for the next text", getEl("textContactSel").innerHTML.includes(B));

  /* ---- agent channels do NOT appear in Texts ---- */
  await globalThis.openAgent("commander-1");
  const convs = await api("/api/conversations?participant=" + encodeURIComponent(A));
  const peerConv = convs.d.conversations.find((c) => c.kind === "peer");
  check("A now has both a peer and an agent channel", !!peerConv && convs.d.conversations.some((c) => c.kind === "agent"), convs.d.conversations.map((c) => c.kind).join(","));
  await globalThis.loadTexts();
  const list2 = getEl("textList").innerHTML;
  check("agent channel excluded from Texts list", !list2.includes("COMMANDER") && list2.includes(B));

  /* ---- B sends a message: honest preview + client-side unread ---- */
  const aRec = JSON.parse(localShim.getItem("vaultIds") || "{}")[A];
  const aPub = typeof aRec.pub === "string" ? JSON.parse(aRec.pub) : aRec.pub;
  const keyB = await VC.sharedKey(bk.priv, aPub);
  const marker = "TEXTS-" + tag + ": hello from B";
  const sealed = await VC.encryptText(keyB, VC.wrapSealed(marker, B));
  await postMsg(peerConv.id, B, sealed.ciphertext, sealed.iv);
  await globalThis.loadTexts();
  const list3 = getEl("textList").innerHTML;
  check("undecrypted preview stays sealed (no fake server preview)", list3.includes("🔒 Encrypted message") && !list3.includes(marker));
  check("unread dot + tab badge show the new text", list3.includes("tdot") && getEl("textBadge").textContent === "1", "badge=" + getEl("textBadge").textContent);

  /* ---- opening the thread decrypts, marks seen, preview becomes honest cache ---- */
  await globalThis.openPeer(B);
  check("message decrypts inside the thread", getEl("thread").innerHTML.includes(marker));
  check("unread badge clears after opening (client-side seen)", getEl("textBadge").textContent === "" && getEl("textBadge").style.display === "none");
  await globalThis.loadTexts();
  const list4 = getEl("textList").innerHTML;
  check("preview now shows the in-session decrypted text", list4.includes(marker) && !list4.includes("tdot"));

  /* ---- contact-picker flow reopens the same channel ---- */
  getEl("textContactSel").value = B;
  await getEl("btnTextGo").onclick();
  check("picker flow lands back in B's thread", getEl("threadTitle").textContent === "🔒 " + B && getEl("threadCard").style.display === "block");

  console.log(fails === 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("ERROR", e.stack || e.message); process.exit(2); });
